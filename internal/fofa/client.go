package fofa

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"mdmap/internal/model"
)

const (
	// FOFAAPIBase is the base URL for the FOFA API.
	FOFAAPIBase = "https://fofa.info/api/v1"
	// defaultFOFATimeout is the default timeout for FOFA API calls.
	defaultFOFATimeout = 30 * time.Second
	// maxFOFAResults is the maximum number of results to fetch.
	maxFOFAResults = 1000
	// fofaPageSize is the number of results per page.
	fofaPageSize = 100
)

// Client is a FOFA API client for searching and validating scan results.
type Client struct {
	email  string
	key    string
	client *http.Client
}

// NewClient creates a new FOFA API client.
func NewClient(email, key string) *Client {
	return &Client{
		email: email,
		key:   key,
		client: &http.Client{
			Timeout: defaultFOFATimeout,
		},
	}
}

// SearchMDNS searches FOFA for mDNS protocol assets in the given CIDR range.
// The FOFA query syntax: protocol="mdns" && ip="x.x.x.x/24"
func (c *Client) SearchMDNS(cidr string, maxResults int) ([]model.FOFAEntry, error) {
	if c.key == "" {
		return nil, fmt.Errorf("FOFA API key not configured")
	}

	query := fmt.Sprintf(`protocol="mdns" && ip="%s"`, cidr)
	return c.search(query, maxResults)
}

// SearchServices searches FOFA for assets on specific ports in the given CIDR.
func (c *Client) SearchServices(cidr string, ports []int, maxResults int) ([]model.FOFAEntry, error) {
	if c.key == "" {
		return nil, fmt.Errorf("FOFA API key not configured")
	}

	// Build port filter
	portStrs := make([]string, len(ports))
	for i, p := range ports {
		portStrs[i] = strconv.Itoa(p)
	}
	portFilter := strings.Join(portStrs, ",")

	query := fmt.Sprintf(`ip="%s" && port="%s"`, cidr, portFilter)
	return c.search(query, maxResults)
}

// search executes a FOFA search query and returns parsed results.
func (c *Client) search(query string, maxResults int) ([]model.FOFAEntry, error) {
	if maxResults <= 0 || maxResults > maxFOFAResults {
		maxResults = maxFOFAResults
	}

	// Encode query in base64
	encodedQuery := base64.StdEncoding.EncodeToString([]byte(query))

	var allEntries []model.FOFAEntry
	page := 1

	for len(allEntries) < maxResults {
		entries, hasMore, err := c.fetchPage(encodedQuery, page, fofaPageSize)
		if err != nil {
			return allEntries, err
		}

		allEntries = append(allEntries, entries...)

		if !hasMore || len(entries) == 0 {
			break
		}
		page++

		// Rate limiting
		time.Sleep(500 * time.Millisecond)
	}

	if len(allEntries) > maxResults {
		allEntries = allEntries[:maxResults]
	}

	return allEntries, nil
}

// fetchPage fetches a single page of FOFA search results.
func (c *Client) fetchPage(encodedQuery string, page, size int) ([]model.FOFAEntry, bool, error) {
	params := url.Values{}
	params.Set("email", c.email)
	params.Set("key", c.key)
	params.Set("qbase64", encodedQuery)
	params.Set("fields", "ip,port,protocol,domain,host,banner,base64_banner")
	params.Set("page", strconv.Itoa(page))
	params.Set("size", strconv.Itoa(size))
	params.Set("full", "true")

	apiURL := fmt.Sprintf("%s/search/all?%s", FOFAAPIBase, params.Encode())

	resp, err := c.client.Get(apiURL)
	if err != nil {
		return nil, false, fmt.Errorf("FOFA API request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, false, fmt.Errorf("failed to read FOFA response: %w", err)
	}

	var searchResp model.FOFASearchResponse
	if err := json.Unmarshal(body, &searchResp); err != nil {
		return nil, false, fmt.Errorf("failed to parse FOFA response: %w", err)
	}

	if searchResp.Error {
		return nil, false, fmt.Errorf("FOFA API error: %s", searchResp.ErrMsg)
	}

	// Parse results
	var entries []model.FOFAEntry
	for _, row := range searchResp.Results {
		entry := model.FOFAEntry{}
		// Results come in order: ip,port,protocol,domain,host,banner,base64_banner
		if len(row) >= 1 {
			entry.IP = row[0]
		}
		if len(row) >= 2 {
			port, _ := strconv.Atoi(row[1])
			entry.Port = port
		}
		if len(row) >= 3 {
			entry.Protocol = row[2]
		}
		if len(row) >= 4 {
			entry.Domain = row[3]
		}
		if len(row) >= 5 {
			entry.Host = row[4]
		}
		if len(row) >= 6 {
			entry.Banner = row[5]
		}
		if len(row) >= 7 {
			entry.Base64Banner = row[6]
		}
		entries = append(entries, entry)
	}

	hasMore := len(entries) == size && searchResp.Size > page*size

	return entries, hasMore, nil
}

// Validate compares local scan results against FOFA data and produces a report.
func (c *Client) Validate(localResults []model.ScanResult, cidr string, ports []int) (*model.ValidationReport, error) {
	// Search FOFA for the same CIDR
	fofaEntries, err := c.SearchMDNS(cidr, maxFOFAResults)
	if err != nil {
		return nil, fmt.Errorf("FOFA search failed: %w", err)
	}

	// Also search for non-mDNS services on scanned ports
	if len(ports) > 0 {
		svcEntries, err := c.SearchServices(cidr, ports, maxFOFAResults/2)
		if err == nil {
			fofaEntries = append(fofaEntries, svcEntries...)
		}
	}

	// Build indices
	localIndex := make(map[string]string) // "ip:port" -> banner summary
	for _, r := range localResults {
		for _, svc := range r.Services {
			key := fmt.Sprintf("%s:%d", r.IP, svc.Port)
			summary := fmt.Sprintf("%s/%s", svc.Protocol, svc.ServiceName)
			localIndex[key] = summary
		}
	}

	fofaIndex := make(map[string]model.FOFAEntry) // "ip:port" -> FOFA entry
	for _, e := range fofaEntries {
		key := fmt.Sprintf("%s:%d", e.IP, e.Port)
		fofaIndex[key] = e
	}

	report := &model.ValidationReport{
		TotalLocal: len(localIndex),
		TotalFOFA:  len(fofaIndex),
	}

	// Find matches and mismatches
	fofaSeen := make(map[string]bool)
	for key, localSummary := range localIndex {
		if fofaEntry, ok := fofaIndex[key]; ok {
			report.Matched++
			fofaSeen[key] = true

			// Compare banner details
			if !strings.Contains(fofaEntry.Banner, localSummary) &&
				!strings.Contains(localSummary, fofaEntry.Protocol) {
				// Not necessarily a mismatch — banner formats differ
			}
		} else {
			report.MissingFromFOFA = append(report.MissingFromFOFA, key)
		}
	}

	// Find FOFA results not in local
	for key := range fofaIndex {
		if !fofaSeen[key] {
			report.MissingFromLocal = append(report.MissingFromLocal, key)
		}
	}

	return report, nil
}

// SearchIP searches FOFA for a specific IP address.
func (c *Client) SearchIP(ip string) ([]model.FOFAEntry, error) {
	query := fmt.Sprintf(`ip="%s"`, ip)
	return c.search(query, 100)
}

// GetAccountInfo retrieves FOFA account information (for verifying API key).
func (c *Client) GetAccountInfo() (map[string]interface{}, error) {
	params := url.Values{}
	params.Set("email", c.email)
	params.Set("key", c.key)

	apiURL := fmt.Sprintf("%s/info/my?%s", FOFAAPIBase, params.Encode())

	resp, err := c.client.Get(apiURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}

	return result, nil
}
