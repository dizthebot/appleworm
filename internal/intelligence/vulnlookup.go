package intelligence

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const DefaultVulnLookupBaseURL = "https://vulnerability.circl.lu"

var vulnLookupCVEIDPattern = regexp.MustCompile(`(?i)^CVE-\d{4}-\d{4,}$`)

// VulnLookupClient fetches public, non-sensitive CVE metadata from a
// Vulnerability-Lookup instance. It must only receive public identifiers such as
// CVE IDs, product names, or CPEs; never payloads, crash excerpts, or private
// lead text.
type VulnLookupClient struct {
	BaseURL    string
	HTTPClient *http.Client
	UserAgent  string
}

type VulnLookupEnrichOptions struct {
	IncludeActivity bool
	DryRun          bool
}

type VulnLookupBatchResult struct {
	Fetched     int                    `json:"fetched"`
	Stored      int                    `json:"stored"`
	DryRun      bool                   `json:"dry_run,omitempty"`
	Enrichments []VulnLookupEnrichment `json:"enrichments"`
}

type VulnLookupEnrichment struct {
	CVEID             string   `json:"cve_id"`
	SourceURL         string   `json:"source_url"`
	FetchedAt         string   `json:"fetched_at"`
	RawSHA256         string   `json:"raw_sha256"`
	Title             string   `json:"title,omitempty"`
	Description       string   `json:"description,omitempty"`
	AffectedProducts  []string `json:"affected_products,omitempty"`
	PublishedAt       string   `json:"published_at,omitempty"`
	UpdatedAt         string   `json:"updated_at,omitempty"`
	ExternalCVSSScore float64  `json:"external_cvss_score,omitempty"`
	ExternalCWEs      []string `json:"external_cwes,omitempty"`
	ExternalRefs      []string `json:"external_references,omitempty"`
	KEVCount          int      `json:"kev_count"`
	SightingCount     int      `json:"sighting_count,omitempty"`
	CommentCount      int      `json:"comment_count,omitempty"`
	BundleCount       int      `json:"bundle_count,omitempty"`
	EPSSScore         float64  `json:"epss_score,omitempty"`
	EPSSPercentile    float64  `json:"epss_percentile,omitempty"`
	EPSSDate          string   `json:"epss_date,omitempty"`
	EndpointErrors    []string `json:"endpoint_errors,omitempty"`
}

func NewVulnLookupClient(baseURL string) *VulnLookupClient {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		baseURL = DefaultVulnLookupBaseURL
	}
	userAgent := strings.TrimSpace(getenvVulnLookupUserAgent())
	if userAgent == "" {
		userAgent = "APPLEWORM-Autonomous/1.0 public-CVE-enrichment"
	}
	return &VulnLookupClient{
		BaseURL:    baseURL,
		HTTPClient: &http.Client{Timeout: 20 * time.Second},
		UserAgent:  userAgent,
	}
}

func getenvVulnLookupUserAgent() string {
	return strings.TrimSpace(os.Getenv("APPLEWORM_VULNLOOKUP_USER_AGENT"))
}

func NormalizeVulnLookupCVEID(cveID string) (string, error) {
	cveID = strings.ToUpper(strings.TrimSpace(cveID))
	if cveID == "" {
		return "", fmt.Errorf("empty CVE id")
	}
	if !vulnLookupCVEIDPattern.MatchString(cveID) {
		return "", fmt.Errorf("invalid CVE id %q", cveID)
	}
	return cveID, nil
}

func (c *VulnLookupClient) Enrich(ctx context.Context, cveID string, opts VulnLookupEnrichOptions) (VulnLookupEnrichment, error) {
	cveID, err := NormalizeVulnLookupCVEID(cveID)
	if err != nil {
		return VulnLookupEnrichment{}, err
	}
	if c == nil {
		c = NewVulnLookupClient("")
	}
	c.normalize()

	hasher := sha256.New()
	vulnPath := "/api/vulnerability/" + url.PathEscape(cveID)
	vulnBody, err := c.get(ctx, vulnPath, nil)
	if err != nil {
		return VulnLookupEnrichment{}, err
	}
	hashEndpointBody(hasher, vulnPath, vulnBody)

	enrichment, err := parseVulnLookupVulnerability(cveID, c.BaseURL+vulnPath, vulnBody)
	if err != nil {
		return VulnLookupEnrichment{}, err
	}
	if enrichment.CVEID != cveID {
		return VulnLookupEnrichment{}, fmt.Errorf("Vulnerability-Lookup returned %s for requested %s", enrichment.CVEID, cveID)
	}
	enrichment.FetchedAt = time.Now().UTC().Format(time.RFC3339)

	if body, err := c.get(ctx, "/api/kev", url.Values{"vuln_id": {cveID}, "per_page": {"100"}}); err == nil {
		hashEndpointBody(hasher, "/api/kev", body)
		enrichment.KEVCount = vulnLookupPayloadCount(body)
	} else {
		enrichment.EndpointErrors = append(enrichment.EndpointErrors, "kev: "+err.Error())
	}

	if body, err := c.get(ctx, "/api/epss/"+url.PathEscape(cveID), nil); err == nil {
		hashEndpointBody(hasher, "/api/epss", body)
		enrichment.EPSSScore, enrichment.EPSSPercentile, enrichment.EPSSDate = parseVulnLookupEPSS(body)
	} else {
		enrichment.EndpointErrors = append(enrichment.EndpointErrors, "epss: "+err.Error())
	}

	if opts.IncludeActivity {
		enrichment.SightingCount = c.countOptionalEndpoint(ctx, hasher, "/api/sighting/", cveID, "sighting", &enrichment.EndpointErrors)
		enrichment.CommentCount = c.countOptionalEndpoint(ctx, hasher, "/api/comment/", cveID, "comment", &enrichment.EndpointErrors)
		enrichment.BundleCount = c.countOptionalEndpoint(ctx, hasher, "/api/bundle/", cveID, "bundle", &enrichment.EndpointErrors)
	}

	sum := hasher.Sum(nil)
	enrichment.RawSHA256 = hex.EncodeToString(sum)
	return enrichment, nil
}

func (c *VulnLookupClient) normalize() {
	c.BaseURL = strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	if c.BaseURL == "" {
		c.BaseURL = DefaultVulnLookupBaseURL
	}
	if c.HTTPClient == nil {
		c.HTTPClient = &http.Client{Timeout: 20 * time.Second}
	}
	c.UserAgent = strings.TrimSpace(c.UserAgent)
	if c.UserAgent == "" {
		c.UserAgent = "APPLEWORM-Autonomous/1.0 public-CVE-enrichment"
	}
}

func (c *VulnLookupClient) get(ctx context.Context, apiPath string, query url.Values) ([]byte, error) {
	c.normalize()
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(apiPath, "/") {
		apiPath = "/" + apiPath
	}
	u.Path = strings.TrimRight(u.Path, "/") + apiPath
	u.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.UserAgent)
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, nil
}

func (c *VulnLookupClient) countOptionalEndpoint(ctx context.Context, hasher hash.Hash, apiPath, cveID, label string, warnings *[]string) int {
	body, err := c.get(ctx, apiPath, url.Values{"vuln_id": {cveID}, "per_page": {"1"}, "page": {"1"}})
	if err != nil {
		*warnings = append(*warnings, label+": "+err.Error())
		return 0
	}
	hashEndpointBody(hasher, apiPath, body)
	return vulnLookupPayloadCount(body)
}

func hashEndpointBody(hasher hash.Hash, name string, body []byte) {
	_, _ = hasher.Write([]byte(name))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(body)
	_, _ = hasher.Write([]byte{0})
}

type vulnLookupVulnerabilityRecord struct {
	CVEMetadata struct {
		CVEID         string `json:"cveId"`
		DatePublished string `json:"datePublished"`
		DateUpdated   string `json:"dateUpdated"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA struct {
			Title        string                       `json:"title"`
			Descriptions []vulnLookupDescription      `json:"descriptions"`
			Affected     []vulnLookupAffected         `json:"affected"`
			Metrics      []map[string]json.RawMessage `json:"metrics"`
			ProblemTypes []vulnLookupProblemType      `json:"problemTypes"`
			References   []vulnLookupVulnerabilityRef `json:"references"`
		} `json:"cna"`
		ADP []struct {
			Metrics      []map[string]json.RawMessage `json:"metrics"`
			ProblemTypes []vulnLookupProblemType      `json:"problemTypes"`
			References   []vulnLookupVulnerabilityRef `json:"references"`
		} `json:"adp"`
	} `json:"containers"`
}

type vulnLookupDescription struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type vulnLookupAffected struct {
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
}

type vulnLookupProblemType struct {
	Descriptions []struct {
		CWEID       string `json:"cweId"`
		Description string `json:"description"`
	} `json:"descriptions"`
}

type vulnLookupVulnerabilityRef struct {
	URL string `json:"url"`
}

func parseVulnLookupVulnerability(cveID, sourceURL string, body []byte) (VulnLookupEnrichment, error) {
	var rec vulnLookupVulnerabilityRecord
	if err := json.Unmarshal(body, &rec); err != nil {
		return VulnLookupEnrichment{}, err
	}
	if strings.TrimSpace(rec.CVEMetadata.CVEID) != "" {
		cveID = strings.ToUpper(strings.TrimSpace(rec.CVEMetadata.CVEID))
	}
	out := VulnLookupEnrichment{
		CVEID:       cveID,
		SourceURL:   sourceURL,
		Title:       strings.TrimSpace(rec.Containers.CNA.Title),
		Description: preferredVulnLookupDescription(rec.Containers.CNA.Descriptions),
		PublishedAt: strings.TrimSpace(rec.CVEMetadata.DatePublished),
		UpdatedAt:   strings.TrimSpace(rec.CVEMetadata.DateUpdated),
	}
	for _, affected := range rec.Containers.CNA.Affected {
		vendor := strings.TrimSpace(affected.Vendor)
		product := strings.TrimSpace(affected.Product)
		switch {
		case vendor != "" && product != "":
			out.AffectedProducts = append(out.AffectedProducts, vendor+" / "+product)
		case vendor != "":
			out.AffectedProducts = append(out.AffectedProducts, vendor)
		case product != "":
			out.AffectedProducts = append(out.AffectedProducts, product)
		}
	}
	for _, metric := range rec.Containers.CNA.Metrics {
		out.ExternalCVSSScore = maxAppleCVSSScore(out.ExternalCVSSScore, vulnLookupMetricScore(metric))
	}
	out.ExternalCWEs = append(out.ExternalCWEs, vulnLookupProblemCWEs(rec.Containers.CNA.ProblemTypes)...)
	for _, ref := range rec.Containers.CNA.References {
		if u := strings.TrimSpace(ref.URL); u != "" {
			out.ExternalRefs = append(out.ExternalRefs, u)
		}
	}
	for _, adp := range rec.Containers.ADP {
		for _, metric := range adp.Metrics {
			out.ExternalCVSSScore = maxAppleCVSSScore(out.ExternalCVSSScore, vulnLookupMetricScore(metric))
		}
		out.ExternalCWEs = append(out.ExternalCWEs, vulnLookupProblemCWEs(adp.ProblemTypes)...)
		for _, ref := range adp.References {
			if u := strings.TrimSpace(ref.URL); u != "" {
				out.ExternalRefs = append(out.ExternalRefs, u)
			}
		}
	}
	out.AffectedProducts = uniqueStrings(out.AffectedProducts)
	out.ExternalCWEs = uniqueStrings(out.ExternalCWEs)
	out.ExternalRefs = uniqueStrings(out.ExternalRefs)
	return out, nil
}

func preferredVulnLookupDescription(descriptions []vulnLookupDescription) string {
	var first string
	for _, desc := range descriptions {
		value := strings.TrimSpace(desc.Value)
		if value == "" {
			continue
		}
		if first == "" {
			first = value
		}
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(desc.Lang)), "en") {
			return value
		}
	}
	return first
}

func vulnLookupMetricScore(metric map[string]json.RawMessage) float64 {
	var best float64
	for _, raw := range metric {
		var direct struct {
			BaseScore float64 `json:"baseScore"`
			CVSSData  *struct {
				BaseScore float64 `json:"baseScore"`
			} `json:"cvssData"`
		}
		if err := json.Unmarshal(raw, &direct); err != nil {
			continue
		}
		best = maxAppleCVSSScore(best, direct.BaseScore)
		if direct.CVSSData != nil {
			best = maxAppleCVSSScore(best, direct.CVSSData.BaseScore)
		}
	}
	return best
}

var vulnLookupCWEPattern = regexp.MustCompile(`(?i)\bCWE-\d+\b`)

func vulnLookupProblemCWEs(problemTypes []vulnLookupProblemType) []string {
	var out []string
	for _, pt := range problemTypes {
		for _, desc := range pt.Descriptions {
			if cwe := strings.ToUpper(strings.TrimSpace(desc.CWEID)); cwe != "" {
				out = append(out, cwe)
			}
			for _, match := range vulnLookupCWEPattern.FindAllString(desc.Description, -1) {
				out = append(out, strings.ToUpper(match))
			}
		}
	}
	return out
}

func vulnLookupPayloadCount(body []byte) int {
	var payload struct {
		Metadata struct {
			Count int `json:"count"`
		} `json:"metadata"`
		Data []json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err == nil {
		if payload.Metadata.Count > 0 {
			return payload.Metadata.Count
		}
		if payload.Data != nil {
			return len(payload.Data)
		}
	}
	var items []json.RawMessage
	if err := json.Unmarshal(body, &items); err == nil {
		return len(items)
	}
	return 0
}

func parseVulnLookupEPSS(body []byte) (score, percentile float64, date string) {
	var payload struct {
		Data []struct {
			EPSS       any    `json:"epss"`
			Percentile any    `json:"percentile"`
			Date       string `json:"date"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || len(payload.Data) == 0 {
		return 0, 0, ""
	}
	item := payload.Data[0]
	return parseVulnLookupFloat(item.EPSS), parseVulnLookupFloat(item.Percentile), strings.TrimSpace(item.Date)
}

func parseVulnLookupFloat(raw any) float64 {
	switch v := raw.(type) {
	case float64:
		return v
	case string:
		n, _ := strconv.ParseFloat(strings.TrimSpace(v), 64)
		return n
	default:
		return 0
	}
}

func (s *AppleCVEStore) EnrichVulnLookup(ctx context.Context, client *VulnLookupClient, cveIDs []string, opts VulnLookupEnrichOptions) (*VulnLookupBatchResult, error) {
	if s == nil && !opts.DryRun {
		return nil, fmt.Errorf("apple CVE store is nil")
	}
	if client == nil {
		client = NewVulnLookupClient("")
	}
	result := &VulnLookupBatchResult{DryRun: opts.DryRun}
	seen := map[string]bool{}
	for _, rawID := range cveIDs {
		cveID, err := NormalizeVulnLookupCVEID(rawID)
		if err != nil {
			return result, err
		}
		if seen[cveID] {
			continue
		}
		seen[cveID] = true
		enrichment, err := client.Enrich(ctx, cveID, opts)
		if err != nil {
			return result, err
		}
		result.Fetched++
		result.Enrichments = append(result.Enrichments, enrichment)
		if opts.DryRun {
			continue
		}
		if err := s.StoreVulnLookupEnrichment(ctx, enrichment); err != nil {
			return result, err
		}
		result.Stored++
	}
	return result, nil
}

func (s *AppleCVEStore) StoreVulnLookupEnrichment(ctx context.Context, enrichment VulnLookupEnrichment) error {
	if s == nil {
		return fmt.Errorf("apple CVE store is nil")
	}
	cveID, err := NormalizeVulnLookupCVEID(enrichment.CVEID)
	if err != nil {
		return err
	}
	enrichment.CVEID = cveID
	if strings.TrimSpace(enrichment.FetchedAt) == "" {
		enrichment.FetchedAt = time.Now().UTC().Format(time.RFC3339)
	}
	affected, err := marshalAppleStringSlice(enrichment.AffectedProducts)
	if err != nil {
		return err
	}
	cwes, err := marshalAppleStringSlice(enrichment.ExternalCWEs)
	if err != nil {
		return err
	}
	refs, err := marshalAppleStringSlice(enrichment.ExternalRefs)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO apple_cve_vulnlookup
(cve_id, source_url, fetched_at, raw_sha256, title, description, affected_products, published_at, updated_at, external_cvss_score, external_cwes, external_references, kev_count, sighting_count, comment_count, bundle_count, epss_score, epss_percentile, epss_date)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(cve_id) DO UPDATE SET
	source_url=excluded.source_url,
	fetched_at=excluded.fetched_at,
	raw_sha256=excluded.raw_sha256,
	title=excluded.title,
	description=excluded.description,
	affected_products=excluded.affected_products,
	published_at=excluded.published_at,
	updated_at=excluded.updated_at,
	external_cvss_score=excluded.external_cvss_score,
	external_cwes=excluded.external_cwes,
	external_references=excluded.external_references,
	kev_count=excluded.kev_count,
	sighting_count=excluded.sighting_count,
	comment_count=excluded.comment_count,
	bundle_count=excluded.bundle_count,
	epss_score=excluded.epss_score,
	epss_percentile=excluded.epss_percentile,
	epss_date=excluded.epss_date`,
		enrichment.CVEID, enrichment.SourceURL, enrichment.FetchedAt, enrichment.RawSHA256,
		enrichment.Title, enrichment.Description, string(affected), enrichment.PublishedAt, enrichment.UpdatedAt,
		enrichment.ExternalCVSSScore, string(cwes), string(refs), enrichment.KEVCount,
		enrichment.SightingCount, enrichment.CommentCount, enrichment.BundleCount,
		enrichment.EPSSScore, enrichment.EPSSPercentile, enrichment.EPSSDate)
	return err
}

func (s *AppleCVEStore) LookupVulnLookupEnrichment(ctx context.Context, cveID string) (*VulnLookupEnrichment, error) {
	if s == nil {
		return nil, fmt.Errorf("apple CVE store is nil")
	}
	cveID, err := NormalizeVulnLookupCVEID(cveID)
	if err != nil {
		return nil, err
	}
	var out VulnLookupEnrichment
	var affected, cwes, refs string
	err = s.db.QueryRowContext(ctx, `
SELECT cve_id, source_url, fetched_at, raw_sha256, title, description, affected_products, published_at, updated_at, external_cvss_score, external_cwes, external_references, kev_count, sighting_count, comment_count, bundle_count, epss_score, epss_percentile, epss_date
FROM apple_cve_vulnlookup WHERE cve_id=?`, cveID).Scan(
		&out.CVEID, &out.SourceURL, &out.FetchedAt, &out.RawSHA256, &out.Title, &out.Description,
		&affected, &out.PublishedAt, &out.UpdatedAt, &out.ExternalCVSSScore, &cwes, &refs,
		&out.KEVCount, &out.SightingCount, &out.CommentCount, &out.BundleCount,
		&out.EPSSScore, &out.EPSSPercentile, &out.EPSSDate)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out.AffectedProducts = unmarshalAppleStringSlice(affected)
	out.ExternalCWEs = unmarshalAppleStringSlice(cwes)
	out.ExternalRefs = unmarshalAppleStringSlice(refs)
	return &out, nil
}
