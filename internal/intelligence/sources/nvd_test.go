package sources

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func newTestNVDConnector(handler http.Handler) *NVDConnector {
	connector := NewNVDConnector("https://nvd.test", "test-api-key")
	connector.retryDelay = 0
	connector.sleep = func(time.Duration) {}
	connector.httpClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Result(), nil
	})}
	return connector
}

func TestNVDConnector_FetchCVEs(t *testing.T) {
	mockResponse := `{
		"resultsPerPage": 1,
		"startIndex": 0,
		"totalResults": 1,
		"vulnerabilities": [{
			"cve": {
				"id": "CVE-2024-12345",
				"published": "2024-01-15T10:00:00.000",
				"lastModified": "2024-01-16T10:00:00.000",
				"descriptions": [{
					"lang": "en",
					"value": "Test vulnerability description"
				}],
				"metrics": {
					"cvssMetricV31": [{
						"cvssData": {
							"baseScore": 7.8
						}
					}]
				},
				"weaknesses": [{
					"description": [{
						"lang": "en",
						"value": "CWE-787"
					}]
				}],
				"references": [{
					"url": "https://example.com/advisory"
				}]
			}
		}]
	}`

	connector := newTestNVDConnector(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(mockResponse))
	}))

	since := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	cves, err := connector.FetchCVEs(context.Background(), since)

	require.NoError(t, err)
	assert.Len(t, cves, 1)
	assert.NotNil(t, cves[0])
	assert.Equal(t, "CVE-2024-12345", cves[0].ID)
	assert.Equal(t, "Test vulnerability description", cves[0].Description)
	assert.Equal(t, 7.8, cves[0].CVSSScore)
}

func TestNVDConnector_Pagination(t *testing.T) {
	page1Response := `{
		"resultsPerPage": 2,
		"startIndex": 0,
		"totalResults": 4,
		"vulnerabilities": [
			{"cve": {"id": "CVE-2024-00001", "published": "2024-01-15T10:00:00.000", "lastModified": "2024-01-15T10:00:00.000", "descriptions": [{"lang": "en", "value": "CVE 1"}], "metrics": {}}},
			{"cve": {"id": "CVE-2024-00002", "published": "2024-01-16T10:00:00.000", "lastModified": "2024-01-16T10:00:00.000", "descriptions": [{"lang": "en", "value": "CVE 2"}], "metrics": {}}}
		]
	}`

	page2Response := `{
		"resultsPerPage": 2,
		"startIndex": 2,
		"totalResults": 4,
		"vulnerabilities": [
			{"cve": {"id": "CVE-2024-00003", "published": "2024-01-17T10:00:00.000", "lastModified": "2024-01-17T10:00:00.000", "descriptions": [{"lang": "en", "value": "CVE 3"}], "metrics": {}}},
			{"cve": {"id": "CVE-2024-00004", "published": "2024-01-18T10:00:00.000", "lastModified": "2024-01-18T10:00:00.000", "descriptions": [{"lang": "en", "value": "CVE 4"}], "metrics": {}}}
		]
	}`

	callCount := 0
	connector := newTestNVDConnector(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)

		if callCount == 1 {
			w.Write([]byte(page1Response))
		} else {
			w.Write([]byte(page2Response))
		}
	}))
	connector.pageSize = 2

	since := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	cves, err := connector.FetchCVEs(context.Background(), since)

	require.NoError(t, err)
	assert.Len(t, cves, 4)
	assert.NotNil(t, cves[0])
	assert.NotNil(t, cves[3])
	assert.Equal(t, "CVE-2024-00001", cves[0].ID)
	assert.Equal(t, "CVE-2024-00004", cves[3].ID)
}

func TestNVDConnector_RateLimiting(t *testing.T) {
	connector := newTestNVDConnector(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		w.Write([]byte(`{"error": "rate limited"}`))
	}))
	connector.maxRetries = 2

	since := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	_, err := connector.FetchCVEs(context.Background(), since)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "rate")
}

func TestNVDConnector_VulnerabilityClassification(t *testing.T) {
	mockResponse := `{
		"resultsPerPage": 1,
		"startIndex": 0,
		"totalResults": 1,
		"vulnerabilities": [{
			"cve": {
				"id": "CVE-2024-99999",
				"published": "2024-01-15T10:00:00.000",
				"lastModified": "2024-01-16T10:00:00.000",
				"descriptions": [{
					"lang": "en",
					"value": "Privilege escalation vulnerability in kernel driver"
				}],
				"metrics": {
					"cvssMetricV31": [{
						"cvssData": {
							"baseScore": 9.1
						}
					}]
				},
				"weaknesses": [{
					"description": [{
						"lang": "en",
						"value": "CWE-269"
					}]
				}],
				"references": [{
					"url": "https://example.com/advisory"
				}]
			}
		}]
	}`

	connector := newTestNVDConnector(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(mockResponse))
	}))

	since := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	cves, err := connector.FetchCVEs(context.Background(), since)

	require.NoError(t, err)
	assert.Len(t, cves, 1)
	assert.NotNil(t, cves[0])
	assert.NotEmpty(t, cves[0].VulnClass)
	assert.Greater(t, cves[0].EstimatedPayout, 0.0)
}

func TestNVDConnector_SeverityMapping(t *testing.T) {
	testCases := []struct {
		cvssScore    float64
		wantSeverity string
	}{
		{9.8, "critical"},
		{8.5, "high"},
		{6.5, "medium"},
		{3.2, "low"},
	}

	for _, tc := range testCases {
		scoreStr := fmt.Sprintf("%f", tc.cvssScore)
		mockResponse := `{
			"resultsPerPage": 1,
			"startIndex": 0,
			"totalResults": 1,
			"vulnerabilities": [{
				"cve": {
					"id": "CVE-2024-12345",
					"published": "2024-01-15T10:00:00.000",
					"lastModified": "2024-01-16T10:00:00.000",
					"descriptions": [{
						"lang": "en",
						"value": "Test vulnerability"
					}],
					"metrics": {
						"cvssMetricV31": [{
							"cvssData": {
								"baseScore": ` + scoreStr + `
							}
						}]
					},
					"references": []
				}
			}]
		}`

		connector := newTestNVDConnector(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(mockResponse))
		}))

		since := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
		cves, err := connector.FetchCVEs(context.Background(), since)

		require.NoError(t, err)
		assert.NotNil(t, cves[0])
		assert.Equal(t, tc.wantSeverity, cves[0].Severity)
	}
}

func TestNVDConnector_ErrorHandling(t *testing.T) {
	connector := newTestNVDConnector(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(`{"error": "internal server error"}`))
	}))
	connector.maxRetries = 1

	since := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	_, err := connector.FetchCVEs(context.Background(), since)

	require.Error(t, err)
}

func TestNVDConnector_ApplePayoutEstimation(t *testing.T) {
	testCases := []struct {
		description       string
		cvssScore         float64
		expectedMinPayout float64
		expectedCategory  string
	}{
		{"RCE via iMessage", 9.8, 250000, "remote_code_execution"},
		{"Sandbox escape to full system", 8.2, 100000, "sandbox_escape"},
		{"Privilege escalation to root", 7.8, 100000, "privilege_escalation"},
	}

	for _, tc := range testCases {
		mockResponse := `{
			"resultsPerPage": 1,
			"startIndex": 0,
			"totalResults": 1,
			"vulnerabilities": [{
				"cve": {
					"id": "CVE-2024-99999",
					"published": "2024-01-15T10:00:00.000",
					"lastModified": "2024-01-16T10:00:00.000",
					"descriptions": [{
						"lang": "en",
						"value": "` + tc.description + `"
					}],
					"metrics": {
						"cvssMetricV31": [{
							"cvssData": {
								"baseScore": 7.8
							}
						}]
					},
					"references": []
				}
			}]
		}`

		connector := newTestNVDConnector(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(mockResponse))
		}))

		since := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
		cves, err := connector.FetchCVEs(context.Background(), since)

		require.NoError(t, err)
		assert.NotNil(t, cves[0])
		assert.GreaterOrEqual(t, cves[0].EstimatedPayout, tc.expectedMinPayout)
	}
}

// Regression (2026-10-20, M2 cve.db): `intel sync -since-days 7` never stored a row. 26,579 CVEs were
// modified in that window; at 100 per page with no pacing, NVD's unauthenticated limit (5 requests per
// rolling 30 s) returned 429 around page 6, the 1/2/4 s retries never cleared the window, and FetchCVEs
// discarded every page already fetched.

func newPacedTestConnector(apiKey string, handler http.Handler) (*NVDConnector, *[]time.Duration) {
	connector := NewNVDConnector("https://nvd.test", apiKey)
	var slept []time.Duration
	connector.sleep = func(d time.Duration) { slept = append(slept, d) }
	clock := time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC)
	connector.now = func() time.Time { return clock }
	connector.httpClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Result(), nil
	})}
	return connector, &slept
}

func nvdPage(start, total int, ids ...string) string {
	vulns := ""
	for i, id := range ids {
		if i > 0 {
			vulns += ","
		}
		vulns += fmt.Sprintf(`{"cve": {"id": %q, "published": "2026-10-19T10:00:00.000", "lastModified": "2026-10-19T10:00:00.000", "descriptions": [{"lang": "en", "value": "x"}], "metrics": {}}}`, id)
	}
	return fmt.Sprintf(`{"resultsPerPage": %d, "startIndex": %d, "totalResults": %d, "vulnerabilities": [%s]}`, len(ids), start, total, vulns)
}

func TestNVDConnector_DefaultPageSizeIsNVDMaximum(t *testing.T) {
	assert.Equal(t, 2000, NewNVDConnector("https://nvd.test", "").pageSize)
}

func TestNVDConnector_PacesRequestsPerNVDGuidance(t *testing.T) {
	for _, tc := range []struct {
		key  string
		want time.Duration
	}{{"", 6 * time.Second}, {"k", 600 * time.Millisecond}} {
		calls := 0
		connector, slept := newPacedTestConnector(tc.key, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			if calls == 1 {
				w.Write([]byte(nvdPage(0, 2, "CVE-2026-0001")))
				return
			}
			w.Write([]byte(nvdPage(1, 2, "CVE-2026-0002")))
		}))
		connector.pageSize = 1
		cves, err := connector.FetchCVEs(context.Background(), time.Date(2026, 10, 13, 0, 0, 0, 0, time.UTC))
		require.NoError(t, err)
		assert.Len(t, cves, 2)
		require.NotEmpty(t, *slept, "second page must be paced (key=%q)", tc.key)
		assert.GreaterOrEqual(t, (*slept)[len(*slept)-1], tc.want, "key=%q", tc.key)
	}
}

func TestNVDConnector_RateLimitBackoffClearsRollingWindow(t *testing.T) {
	calls := 0
	connector, slept := newPacedTestConnector("", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Write([]byte(nvdPage(0, 1, "CVE-2026-0003")))
	}))
	cves, err := connector.FetchCVEs(context.Background(), time.Date(2026, 10, 13, 0, 0, 0, 0, time.UTC))
	require.NoError(t, err)
	assert.Len(t, cves, 1)
	maxSleep := time.Duration(0)
	for _, d := range *slept {
		if d > maxSleep {
			maxSleep = d
		}
	}
	assert.GreaterOrEqual(t, maxSleep, 30*time.Second, "a 429 backoff must outlast NVD's 30 s rolling window")
}

func TestNVDConnector_MidPaginationRateLimitKeepsFetchedPages(t *testing.T) {
	calls := 0
	connector, _ := newPacedTestConnector("", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.Write([]byte(nvdPage(0, 3, "CVE-2026-0004")))
			return
		}
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	connector.pageSize = 1
	connector.maxRetries = 2
	cves, err := connector.FetchCVEs(context.Background(), time.Date(2026, 10, 13, 0, 0, 0, 0, time.UTC))
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrNVDRateLimited)
	require.Len(t, cves, 1, "pages fetched before the rate limit must be returned, not discarded")
	assert.Equal(t, "CVE-2026-0004", cves[0].ID)
}

func TestNVDConnector_FetchCVEsRangeUsesGivenWindow(t *testing.T) {
	var gotStart, gotEnd string
	connector, _ := newPacedTestConnector("", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotStart = r.URL.Query().Get("lastModStartDate")
		gotEnd = r.URL.Query().Get("lastModEndDate")
		w.Write([]byte(nvdPage(0, 0)))
	}))
	start := time.Date(2026, 10, 19, 0, 0, 0, 0, time.UTC)
	end := time.Date(2026, 10, 19, 12, 0, 0, 0, time.UTC)
	_, err := connector.FetchCVEsRange(context.Background(), start, end)
	require.NoError(t, err)
	assert.Equal(t, "2026-10-19T00:00:00.000", gotStart)
	assert.Equal(t, "2026-10-19T12:00:00.000", gotEnd)
}

// Regression (2026-10-20): every stored NVD row had affected_platforms=null and `intel stats` reported
// apple_specific=0 for 7,072 CVEs that included Apple ones. Apple detection keys off structured NVD fields:
// the CNA sourceIdentifier and the CPE vendor, never description prose.
func TestNVDConnector_ApplePlatformsFromStructuredFields(t *testing.T) {
	connector := NewNVDConnector("https://nvd.test", "")
	cpe := nvdCVE{ID: "CVE-2026-1000", Configurations: []nvdConfiguration{{Nodes: []nvdNode{{CPEMatch: []nvdCPEMatch{
		{Criteria: "cpe:2.3:o:apple:macos:*:*:*:*:*:*:*:*", Vulnerable: true},
		{Criteria: "cpe:2.3:o:apple:iphone_os:*:*:*:*:*:*:*:*", Vulnerable: true},
		{Criteria: "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", Vulnerable: true},
	}}}}}}
	got := connector.convertNVDCVE(&cpe)
	assert.ElementsMatch(t, []string{"apple:macos", "apple:iphone_os"}, got.AffectedPlatforms)

	cna := nvdCVE{ID: "CVE-2026-1001", SourceIdentifier: "product-security@apple.com"}
	assert.Equal(t, []string{"apple:cna"}, connector.convertNVDCVE(&cna).AffectedPlatforms,
		"an Apple-assigned CVE awaiting NVD analysis (no CPEs yet) is still Apple-specific")

	prose := nvdCVE{ID: "CVE-2026-1002", SourceIdentifier: "cve@mitre.org", Descriptions: []nvdDescription{{Lang: "en", Value: "A flaw in a macOS-compatible Apple-like parser"}}}
	assert.Empty(t, connector.convertNVDCVE(&prose).AffectedPlatforms, "description prose must not mark a CVE Apple-specific")
}
