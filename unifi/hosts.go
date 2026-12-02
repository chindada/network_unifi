package unifi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"

	"github.com/chindada/network_unifi/catalog"
)

const (
	hostsPath     = "/v1/hosts"
	hostLabelName = "name"
)

// HostSummary is the scrubbed Site Manager identity an operator uses to select a console.
type HostSummary struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

// ListHosts retrieves the complete Site Manager host list without selecting a console.
// For example, pass a key from LoadAPIKey and choose one returned ID in private configuration.
func ListHosts(ctx context.Context, key Secret, opts ...Option) ([]HostSummary, error) {
	if key.value == "" {
		return nil, invalidConfig("UNIFI_API_KEY")
	}
	c, err := newClient(Config{APIKey: key}, opts...)
	if err != nil {
		return nil, err
	}
	hosts := []HostSummary{}
	seen := make(map[string]bool)
	var token string
	for range c.options.maxPageRequests {
		page, pageErr := c.hostPage(ctx, token)
		if pageErr != nil {
			return nil, pageErr
		}
		for _, host := range page.Data {
			if host.ID == "" {
				return nil, &Error{Kind: Decode, Message: "host is missing its ID"}
			}
			hosts = append(hosts, HostSummary{ID: c.Scrub(host.ID), Name: c.Scrub(host.displayName())})
		}
		token = page.NextToken
		if token == "" {
			return hosts, nil
		}
		if seen[token] || key.contains(token) {
			return nil, &Error{Kind: PagingInconsistent, Message: "invalid hosts pagination token"}
		}
		seen[token] = true
	}
	return nil, &Error{Kind: PagingInconsistent, Message: "hosts page budget exhausted"}
}

// hostListing decodes the documented envelope and strictly selects listed host fields.
type hostListing struct {
	Data      []listedHost `json:"data"`
	NextToken string       `json:"nextToken"`
}

type listedHost struct {
	ID            string          `json:"id"`
	ReportedState json.RawMessage `json:"reportedState"`
}

// displayName reads optional reported labels, whose types vary by console version.
func (h listedHost) displayName() string {
	var labels map[string]json.RawMessage
	if json.Unmarshal(h.ReportedState, &labels) != nil {
		return ""
	}
	for _, field := range []string{hostLabelName, "hostname", "hostName"} {
		var name string
		if json.Unmarshal(labels[field], &name) == nil && name != "" {
			return name
		}
	}
	return ""
}

// hostPage uses the same bounded GET transport without adding an entry to the Network catalog.
func (c *Client) hostPage(ctx context.Context, token string) (hostListing, error) {
	ctx, cancel := context.WithTimeout(ctx, c.options.timeout)
	defer cancel()
	target := CloudOrigin + hostsPath
	if token != "" {
		target += "?" + url.Values{"nextToken": {token}}.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
	if err != nil {
		return hostListing{}, &Error{Kind: InvalidParameter, Message: "invalid hosts request"}
	}
	req.Header.Set("X-Api-Key", c.cfg.APIKey.value)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "network_unifi-go")
	op := catalog.Operation{
		ID:            "listHosts",
		Method:        http.MethodGet,
		PathTemplate:  hostsPath,
		SuccessStatus: http.StatusOK,
		SuccessBody:   true,
	}
	response, err := c.sendGET(req, op)
	if err != nil {
		return hostListing{}, err
	}
	if response.Status != op.SuccessStatus {
		failure := c.operationError(APIStatus, op)
		failure.Status = response.Status
		return hostListing{}, failure
	}
	var page hostListing
	if json.Unmarshal(response.rawBody, &page) != nil || page.Data == nil {
		return hostListing{}, &Error{Kind: Decode, Message: "hosts response has no valid data array"}
	}
	return page, nil
}
