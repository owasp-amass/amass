// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package azuredns reads the public DNS zones of an Azure subscription
// and the record sets in them, so that what the subscription publishes
// can be compared with what Amass found. It signs in as an application
// (a service principal) with its client secret and only reads: the DNS
// Zone Reader role, or Reader, is all it needs. Private DNS zones are
// another kind of resource and are never listed.
package azuredns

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
)

const (
	loginEndpoint  = "https://login.microsoftonline.com"
	manageEndpoint = "https://management.azure.com"
	scope          = "https://management.azure.com/.default"
	apiVersion     = "2018-05-01"
	// maxPages bounds the pages one list reads.
	maxPages       = 10_000
	requestTimeout = 60 * time.Second
	maxAnswer      = 64 << 20
	maxRefusal     = 500
)

// Account is what signs in and what is read: the directory (tenant) the
// application is registered in, its client ID and secret, and the
// subscription whose zones are read.
type Account struct {
	Tenant, ClientID, ClientSecret, Subscription string
}

// Client reads one subscription.
type Client struct {
	login, manage string
	account       Account
	token         string
	// HTTP makes the requests; nil is a client with a timeout.
	HTTP *http.Client
}

// New makes a client for an account, refusing one that lacks a part.
func New(a Account) (*Client, error) {
	var missing []string
	for _, f := range []struct{ value, what string }{
		{a.Tenant, "options.export.azure-dns.tenant (the directory ID)"},
		{a.Subscription, "options.export.azure-dns.subscription (the subscription ID)"},
		{a.ClientID, "the client ID (amass secrets set -set export AzureDNS username)"},
		{a.ClientSecret, "the client secret (amass secrets set -set export AzureDNS secret)"},
	} {
		if strings.TrimSpace(f.value) == "" {
			missing = append(missing, f.what)
		}
	}
	if len(missing) > 0 {
		return nil, errors.New("azure-dns is not set up: it lacks " + strings.Join(missing, ", "))
	}
	for _, id := range []string{a.Tenant, a.Subscription} {
		if strings.ContainsAny(id, "/?#%") {
			return nil, fmt.Errorf("azure-dns: %q is not a tenant or subscription ID", id)
		}
	}
	return &Client{login: loginEndpoint, manage: manageEndpoint, account: a}, nil
}

// Zone is a DNS zone, by its resource ID and name.
type Zone struct {
	ID, Name string
}

// Record is a record set: its name, type and values, or for an alias,
// the ID of the resource it points at.
type Record struct {
	Name, Type string
	Values     []string
	Alias      string
}

// Snapshot is what a subscription publishes: its public zones and their
// records.
type Snapshot struct {
	Zones   []Zone
	Records []Record
}

// Read reads the subscription's public zones and their records. only,
// when not empty, names the zones read, by name.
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
			return nil, fmt.Errorf("azure-dns zone %s: %w", z.Name, err)
		}
		s.Zones = append(s.Zones, z)
		s.Records = append(s.Records, records...)
	}
	return s, nil
}

// Zones lists the subscription's public DNS zones.
func (c *Client) Zones(ctx context.Context) ([]Zone, error) {
	var out []Zone
	path := "/subscriptions/" + c.account.Subscription + "/providers/Microsoft.Network/dnszones"
	err := c.list(ctx, path, func(raw json.RawMessage) error {
		var page []struct {
			ID         string `json:"id"`
			Name       string `json:"name"`
			Properties struct {
				ZoneType string `json:"zoneType"`
			} `json:"properties"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		for _, z := range page {
			if strings.EqualFold(z.Properties.ZoneType, "Private") {
				continue
			}
			out = append(out, Zone{ID: z.ID, Name: strings.ToLower(strings.TrimSuffix(z.Name, "."))})
		}
		return nil
	})
	return out, err
}

// Records lists the record sets of a zone, by the zone's resource ID.
func (c *Client) Records(ctx context.Context, zoneID string) ([]Record, error) {
	if !strings.HasPrefix(zoneID, "/subscriptions/") || strings.ContainsAny(zoneID, "?#") {
		return nil, fmt.Errorf("%q is not a zone's resource ID", zoneID)
	}
	var out []Record
	err := c.list(ctx, zoneID+"/recordsets", func(raw json.RawMessage) error {
		var page []struct {
			Type       string `json:"type"`
			Properties struct {
				FQDN     string `json:"fqdn"`
				ARecords []struct {
					Address string `json:"ipv4Address"`
				} `json:"ARecords"`
				AAAARecords []struct {
					Address string `json:"ipv6Address"`
				} `json:"AAAARecords"`
				CNAME struct {
					Name string `json:"cname"`
				} `json:"CNAMERecord"`
				Target struct {
					ID string `json:"id"`
				} `json:"targetResource"`
			} `json:"properties"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		for _, s := range page {
			typ := strings.ToUpper(s.Type[strings.LastIndex(s.Type, "/")+1:])
			r := Record{Name: strings.ToLower(strings.TrimSuffix(s.Properties.FQDN, ".")), Type: typ,
				Alias: s.Properties.Target.ID}
			for _, a := range s.Properties.ARecords {
				r.Values = append(r.Values, a.Address)
			}
			for _, a := range s.Properties.AAAARecords {
				r.Values = append(r.Values, a.Address)
			}
			if s.Properties.CNAME.Name != "" {
				r.Values = append(r.Values, s.Properties.CNAME.Name)
			}
			if r.Name != "" {
				out = append(out, r)
			}
		}
		return nil
	})
	return out, err
}

// list reads every page of a list. The next page is asked for at the
// address Azure names only when it is on the management endpoint, so a
// token is never sent anywhere else.
func (c *Client) list(ctx context.Context, path string, add func(json.RawMessage) error) error {
	next := c.manage + path + "?api-version=" + apiVersion
	for page := 0; page < maxPages && next != ""; page++ {
		var answer struct {
			Value    json.RawMessage `json:"value"`
			NextLink string          `json:"nextLink"`
		}
		if err := c.get(ctx, next, &answer); err != nil {
			return err
		}
		if err := add(answer.Value); err != nil {
			return fmt.Errorf("azure's answer to %s is not a list: %w", path, err)
		}
		next = ""
		if answer.NextLink != "" {
			if !strings.HasPrefix(answer.NextLink, c.manage+"/") {
				return fmt.Errorf("azure named a next page away from %s; the list is read in part", c.manage)
			}
			next = answer.NextLink
		}
	}
	if next != "" {
		return fmt.Errorf("azure-dns: %s has more than %d pages; it is read in part", path, maxPages)
	}
	return nil
}

// signIn gets an access token for the management API with the client
// secret, once.
func (c *Client) signIn(ctx context.Context) error {
	if c.token != "" {
		return nil
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {c.account.ClientID},
		"client_secret": {c.account.ClientSecret}, "scope": {scope}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.login+"/"+url.PathEscape(c.account.Tenant)+"/oauth2/v2.0/token", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var answer struct {
		AccessToken string `json:"access_token"`
	}
	if err := c.do(req, &answer); err != nil {
		return fmt.Errorf("signing in to azure: %w", err)
	}
	if answer.AccessToken == "" {
		return errors.New("signing in to azure: no access token was given")
	}
	c.token = answer.AccessToken
	return nil
}

// get makes one request of the management API.
func (c *Client) get(ctx context.Context, address string, into any) error {
	if err := c.signIn(ctx); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	return c.do(req, into)
}

// do makes a request and decodes its answer. A refusal is an error with
// its status and what Azure says, never a secret or a token.
func (c *Client) do(req *http.Request, into any) error {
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
			return fmt.Errorf("azure (%s) did not answer: %w", req.URL.Host, uerr.Err)
		}
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// the management API says {"error": {"code", "message"}}, and
		// the sign-in {"error": "<code>", "error_description"}
		var refusal struct {
			Error       json.RawMessage `json:"error"`
			Description string          `json:"error_description"`
		}
		var api struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		}
		said := strings.Join(strings.Fields(string(answer)), " ")
		if json.Unmarshal(answer, &refusal) == nil {
			switch {
			case json.Unmarshal(refusal.Error, &api) == nil && api.Code != "":
				said = api.Code + ": " + api.Message
			case refusal.Description != "":
				said = refusal.Description
			}
		}
		if len(said) > maxRefusal {
			said = said[:maxRefusal] + "…"
		}
		return fmt.Errorf("azure answered %s to %s: %s", resp.Status, req.URL.Path, said)
	}
	return json.Unmarshal(answer, into)
}
