// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package cloudflare reads the zones a Cloudflare API token can see and
// the DNS records published in them, so that what the account publishes
// can be compared with what Amass found. It only reads: a token with the
// Zone Read and DNS Read permissions is all it needs.
package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	endpoint = "https://api.cloudflare.com/client/v4"
	// zonePage and recordPage are the most one request lists.
	zonePage   = 50
	recordPage = 5000
	// maxPages bounds the pages one list reads.
	maxPages       = 10_000
	requestTimeout = 60 * time.Second
	maxAnswer      = 64 << 20
	maxRefusal     = 500
)

// Client reads what one API token can see.
type Client struct {
	base  string
	token string
	// HTTP makes the requests; nil is a client with a timeout.
	HTTP *http.Client
}

// New makes a client with an API token.
func New(token string) (*Client, error) {
	if token = strings.TrimSpace(token); token == "" {
		return nil, errors.New("cloudflare is not set up: store an API token with Zone Read and DNS Read with " +
			"amass secrets set -set export Cloudflare apikey")
	}
	return &Client{base: endpoint, token: token}, nil
}

// Zone is a zone.
type Zone struct {
	ID, Name, Status string
}

// Record is a DNS record. Proxied marks an address record Cloudflare
// answers for with its own addresses: its content is the origin, which
// is not published.
type Record struct {
	Name, Type, Content string
	Proxied             bool
}

// Snapshot is what the token can see: the zones and their records.
type Snapshot struct {
	Zones   []Zone
	Records []Record
}

// Read reads the zones and their records. only, when not empty, names
// the zones read, by name; the rest are left out.
func (c *Client) Read(ctx context.Context, only []string) (*Snapshot, error) {
	zones, err := c.Zones(ctx)
	if err != nil {
		return nil, err
	}
	wanted := map[string]bool{}
	for _, z := range only {
		if z = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(z), ".")); z != "" {
			wanted[z] = true
		}
	}
	s := &Snapshot{}
	for _, z := range zones {
		if len(wanted) > 0 && !wanted[z.Name] {
			continue
		}
		records, err := c.Records(ctx, z.ID)
		if err != nil {
			return nil, fmt.Errorf("cloudflare zone %s: %w", z.Name, err)
		}
		s.Zones = append(s.Zones, z)
		s.Records = append(s.Records, records...)
	}
	return s, nil
}

// Zones lists the zones.
func (c *Client) Zones(ctx context.Context) ([]Zone, error) {
	var out []Zone
	err := c.list(ctx, "/zones", zonePage, func(raw json.RawMessage) error {
		var page []struct {
			ID     string `json:"id"`
			Name   string `json:"name"`
			Status string `json:"status"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		for _, z := range page {
			out = append(out, Zone{ID: z.ID, Name: strings.ToLower(strings.TrimSuffix(z.Name, ".")), Status: z.Status})
		}
		return nil
	})
	return out, err
}

// Records lists the DNS records of a zone.
func (c *Client) Records(ctx context.Context, zoneID string) ([]Record, error) {
	var out []Record
	err := c.list(ctx, "/zones/"+url.PathEscape(zoneID)+"/dns_records", recordPage, func(raw json.RawMessage) error {
		var page []struct {
			Name    string `json:"name"`
			Type    string `json:"type"`
			Content string `json:"content"`
			Proxied bool   `json:"proxied"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		for _, r := range page {
			out = append(out, Record{Name: strings.ToLower(strings.TrimSuffix(r.Name, ".")),
				Type: strings.ToUpper(r.Type), Content: r.Content, Proxied: r.Proxied})
		}
		return nil
	})
	return out, err
}

// list reads every page of a list, handing each page's results to add.
func (c *Client) list(ctx context.Context, path string, size int, add func(json.RawMessage) error) error {
	for page := 1; page <= maxPages; page++ {
		q := url.Values{"page": {strconv.Itoa(page)}, "per_page": {strconv.Itoa(size)}}
		var answer struct {
			Result     json.RawMessage `json:"result"`
			ResultInfo struct {
				TotalPages int `json:"total_pages"`
				Count      int `json:"count"`
			} `json:"result_info"`
		}
		if err := c.get(ctx, path+"?"+q.Encode(), &answer); err != nil {
			return err
		}
		if err := add(answer.Result); err != nil {
			return fmt.Errorf("cloudflare's answer to %s is not a list: %w", path, err)
		}
		if answer.ResultInfo.Count == 0 || page >= answer.ResultInfo.TotalPages {
			return nil
		}
	}
	return fmt.Errorf("cloudflare: %s has more than %d pages; it is read in part", path, maxPages)
}

// get makes one request and decodes its answer. A refusal is an error
// with its status and what Cloudflare says, never the token.
func (c *Client) get(ctx context.Context, path string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "amass-reconcile")
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: requestTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			return fmt.Errorf("cloudflare (%s) did not answer: %w", req.URL.Host, uerr.Err)
		}
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	var envelope struct {
		Success bool `json:"success"`
		Errors  []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
	}
	_ = json.Unmarshal(answer, &envelope)
	if resp.StatusCode < 200 || resp.StatusCode > 299 || !envelope.Success {
		said := strings.Join(strings.Fields(string(answer)), " ")
		if len(envelope.Errors) > 0 {
			var parts []string
			for _, e := range envelope.Errors {
				parts = append(parts, fmt.Sprintf("%d %s", e.Code, e.Message))
			}
			said = strings.Join(parts, "; ")
		}
		if len(said) > maxRefusal {
			said = said[:maxRefusal] + "…"
		}
		return fmt.Errorf("cloudflare answered %s to %s: %s", resp.Status, req.URL.Path, said)
	}
	return json.Unmarshal(answer, into)
}

// Check asks Cloudflare whether the token is valid and active: it reads
// no zone.
func (c *Client) Check(ctx context.Context) error {
	var answer struct {
		Result struct {
			Status string `json:"status"`
		} `json:"result"`
	}
	if err := c.get(ctx, "/user/tokens/verify", &answer); err != nil {
		return err
	}
	if answer.Result.Status != "active" {
		return fmt.Errorf("cloudflare says the token is %q, not active", answer.Result.Status)
	}
	return nil
}
