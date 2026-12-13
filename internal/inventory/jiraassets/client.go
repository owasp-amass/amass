// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package jiraassets reads the objects of Jira Service Management Assets
// (the cloud product) as an inventory, and creates there the objects it
// lacks. Assets has no layout of its own: each site defines its object
// types and their attributes, so a mapping says which object type holds
// each kind of asset and which attribute names it. The package creates
// objects; it changes none and deletes none.
package jiraassets

import (
	"bytes"
	"context"
	"encoding/base64"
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
	// pageSize is how many objects one request asks for.
	pageSize = 100
	// maxObjects bounds what is read of one object type.
	maxObjects = 1_000_000
	// requestTimeout bounds one request.
	requestTimeout = 60 * time.Second
	// maxAnswer is how much of an answer is read, and maxRefusal how much
	// of a refusal is reported.
	maxAnswer  = 64 << 20
	maxRefusal = 500
)

// Auth is how a client proves who it is: an Atlassian account's email
// address and an API token of that account.
type Auth struct {
	Email string
	Token string
}

// Client talks to the Assets API of one workspace.
type Client struct {
	base string
	auth string
	// HTTP makes the requests; nil is a client with a timeout.
	HTTP *http.Client
}

// New makes a client for the Assets API at an address, which names the
// workspace: https://api.atlassian.com/jsm/assets/workspace/<id>/v1. The
// address must be https, so that the token is not sent in the clear; only
// this machine itself may be http.
func New(address string, auth Auth) (*Client, error) {
	address = strings.TrimSpace(address)
	if address == "" {
		return nil, errors.New("jira-assets is not set up: the configuration's options.export.jira-assets lacks url")
	}
	if err := export.SafeAddress(address); err != nil {
		return nil, fmt.Errorf("jira-assets url: %w", err)
	}
	email, token := strings.TrimSpace(auth.Email), strings.TrimSpace(auth.Token)
	if email == "" || token == "" {
		return nil, errors.New("jira-assets is not set up: store the account's email address and its API token " +
			"with amass secrets set -set " + export.CredentialSet + " Jira-Assets username (and apikey)")
	}
	return &Client{base: strings.TrimRight(address, "/"),
		auth: "Basic " + base64.StdEncoding.EncodeToString([]byte(email+":"+token))}, nil
}

// do makes one request of the API and reads the answer into out. An
// answer that is not a success is an error with its status and the start
// of what it says, never the token.
func (c *Client) do(ctx context.Context, method, path string, query url.Values, body, out any) error {
	var payload io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		payload = bytes.NewReader(data)
	}
	address := c.base + "/" + strings.TrimPrefix(path, "/")
	if len(query) > 0 {
		address += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, address, payload)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", c.auth)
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
			return fmt.Errorf("jira assets (%s) did not answer: %w", req.URL.Host, uerr.Err)
		}
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		said := strings.Join(strings.Fields(string(answer)), " ")
		if len(said) > maxRefusal {
			said = said[:maxRefusal] + "…"
		}
		return fmt.Errorf("jira assets answered %s to %s %s: %s", resp.Status, method, path, said)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(answer, out); err != nil {
		return fmt.Errorf("jira assets' answer to %s %s could not be read: %w", method, path, err)
	}
	return nil
}

// id is an ID as text: Assets writes its IDs as text in some answers and
// as numbers in others.
type id string

func (i *id) UnmarshalJSON(data []byte) error {
	var s string
	if json.Unmarshal(data, &s) == nil {
		*i = id(s)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(data, &n); err != nil {
		return err
	}
	*i = id(n.String())
	return nil
}

// attribute is one attribute of an object type.
type attribute struct {
	ID   id     `json:"id"`
	Name string `json:"name"`
}

// attributes reads the attributes of an object type.
func (c *Client) attributes(ctx context.Context, typeID string) ([]attribute, error) {
	var out []attribute
	err := c.do(ctx, http.MethodGet, "objecttype/"+url.PathEscape(typeID)+"/attributes", nil, nil, &out)
	return out, err
}

// object is one object, with the values of its attributes.
type object struct {
	ID         id     `json:"id"`
	Label      string `json:"label"`
	Attributes []struct {
		AttributeID id `json:"objectTypeAttributeId"`
		Values      []struct {
			Value        string `json:"value"`
			DisplayValue string `json:"displayValue"`
		} `json:"objectAttributeValues"`
	} `json:"attributes"`
}

// value is the first value an object has for an attribute: what it
// displays, or else its value.
func (o object) value(attributeID string) string {
	if attributeID == "" {
		return ""
	}
	for _, a := range o.Attributes {
		if string(a.AttributeID) != attributeID || len(a.Values) == 0 {
			continue
		}
		if v := strings.TrimSpace(a.Values[0].DisplayValue); v != "" {
			return v
		}
		return strings.TrimSpace(a.Values[0].Value)
	}
	return ""
}

// stored is an attribute's value as Assets stores it, which a date's is
// in one format whatever the user's settings, or what it shows when it
// has no other.
func (o object) stored(attributeID string) string {
	if attributeID == "" {
		return ""
	}
	for _, a := range o.Attributes {
		if string(a.AttributeID) != attributeID || len(a.Values) == 0 {
			continue
		}
		if v := strings.TrimSpace(a.Values[0].Value); v != "" {
			return v
		}
		return strings.TrimSpace(a.Values[0].DisplayValue)
	}
	return ""
}

// objects reads the objects of an object type, a page at a time, with
// their attributes.
func (c *Client) objects(ctx context.Context, typeID string) ([]object, error) {
	if strings.Trim(typeID, "0123456789") != "" {
		return nil, fmt.Errorf("an object type is named by its number, and %q is not one", typeID)
	}
	var out []object
	for start := 0; start < maxObjects; {
		query := url.Values{"startAt": {strconv.Itoa(start)}, "maxResults": {strconv.Itoa(pageSize)},
			"includeAttributes": {"true"}}
		var page struct {
			Values []object `json:"values"`
			Total  int      `json:"total"`
			IsLast *bool    `json:"isLast"`
		}
		if err := c.do(ctx, http.MethodPost, "object/aql", query, map[string]string{"qlQuery": "objectTypeId = " + typeID},
			&page); err != nil {
			return nil, err
		}
		out = append(out, page.Values...)
		start += len(page.Values)
		// the answer says when it is the last page, or how many there are;
		// one that says neither is the last when it is not full
		var last bool
		switch {
		case len(page.Values) == 0:
			last = true
		case page.IsLast != nil:
			last = *page.IsLast
		case page.Total > 0:
			last = start >= page.Total
		default:
			last = len(page.Values) < pageSize
		}
		if last {
			break
		}
	}
	return out, nil
}
