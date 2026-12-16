// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package netbox reads a NetBox instance's addresses, networks and
// autonomous systems as an inventory, and puts what Amass holds into one:
// as files NetBox's own import reads, or through its REST API. It creates
// what NetBox lacks and fills DNS names NetBox has left empty; it changes
// nothing else and deletes nothing.
package netbox

import (
	"bytes"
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

	"github.com/owasp-amass/amass/v5/internal/export"
)

const (
	// pageSize is how many objects one request asks for; NetBox gives
	// fewer when its own limit is lower.
	pageSize = 200
	// maxObjects bounds what is read of one kind of object.
	maxObjects = 2_000_000
	// batchSize is how many objects one request creates or changes.
	batchSize = 100
	// requestTimeout bounds one request.
	requestTimeout = 60 * time.Second
	// maxAnswer is how much of an answer is read, and maxRefusal how much
	// of a refusal is reported.
	maxAnswer  = 64 << 20
	maxRefusal = 500
)

// Client talks to one NetBox instance.
type Client struct {
	base  string
	token string
	// HTTP makes the requests; nil is a client with a timeout.
	HTTP *http.Client
}

// New makes a client for the NetBox at an address, such as
// https://netbox.example.com, with an API token. The address must be
// https, so that the token is not sent in the clear; only this machine
// itself may be http.
func New(address, token string) (*Client, error) {
	address = strings.TrimSpace(address)
	if address == "" {
		return nil, errors.New("netbox is not set up: the configuration's options.export.netbox lacks url")
	}
	if err := export.SafeAddress(address); err != nil {
		return nil, fmt.Errorf("netbox url: %w", err)
	}
	if token = strings.TrimSpace(token); token == "" {
		return nil, errors.New("netbox is not set up: store its API token with amass secrets set -set " +
			export.CredentialSet + " NetBox apikey")
	}
	base := strings.TrimSuffix(strings.TrimRight(address, "/"), "/api")
	return &Client{base: base, token: token}, nil
}

// authorization is the token as NetBox reads it: a token of the newer kind
// (nbt_<key>.<token>) is a bearer token, an older one is sent as Token.
func (c *Client) authorization() string {
	if strings.HasPrefix(c.token, "nbt_") {
		return "Bearer " + c.token
	}
	return "Token " + c.token
}

// do makes one request of the API and returns the answer. An answer that
// is not a success is an error with its status and the start of what it
// says, never the token.
func (c *Client) do(ctx context.Context, method, path string, body any) ([]byte, error) {
	var payload io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		payload = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+"/api/"+strings.TrimPrefix(path, "/"), payload)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", c.authorization())
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "amass-export")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: requestTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			return nil, fmt.Errorf("netbox (%s) did not answer: %w", req.URL.Host, uerr.Err)
		}
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		said := strings.Join(strings.Fields(string(answer)), " ")
		if len(said) > maxRefusal {
			said = said[:maxRefusal] + "…"
		}
		return nil, fmt.Errorf("netbox answered %s to %s %s: %s", resp.Status, method, req.URL.Path, said)
	}
	return answer, nil
}

// list reads every object of a list, a page at a time. The pages are asked
// for by position, never by the address NetBox names for the next one, so
// that a request only ever goes to the address the user gave.
func (c *Client) list(ctx context.Context, path string, query url.Values) ([]map[string]any, error) {
	var out []map[string]any
	for offset := 0; offset < maxObjects; {
		q := url.Values{}
		for k, v := range query {
			q[k] = v
		}
		q.Set("limit", strconv.Itoa(pageSize))
		q.Set("offset", strconv.Itoa(offset))
		answer, err := c.do(ctx, http.MethodGet, path+"?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		var page struct {
			Count   int              `json:"count"`
			Results []map[string]any `json:"results"`
		}
		if err := decodeNumbers(answer, &page); err != nil {
			return nil, fmt.Errorf("netbox's answer to %s is not a list of objects: %w", path, err)
		}
		out = append(out, page.Results...)
		offset += len(page.Results)
		if len(page.Results) == 0 || offset >= page.Count {
			break
		}
	}
	return out, nil
}

// decodeNumbers reads JSON keeping numbers as written, so that an ID is
// not read as a fraction.
func decodeNumbers(data []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return dec.Decode(into)
}

// text is a field of an object as text: text and numbers as written, and
// an object (a status, a tenant) as its value or its name.
func text(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case json.Number:
		return t.String()
	case map[string]any:
		for _, key := range []string{"value", "name"} {
			if s, ok := t[key].(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}

// id is an object's numeric ID, or zero.
func id(o map[string]any) int {
	n, _ := o["id"].(json.Number)
	i, _ := strconv.Atoi(n.String())
	return i
}

// Check reads one prefix, as a read of the inventory does, with the
// token: it changes nothing.
func (c *Client) Check(ctx context.Context) error {
	_, err := c.do(ctx, http.MethodGet, "ipam/prefixes/?limit=1", nil)
	return err
}
