// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package servicenow reads a ServiceNow instance's configuration items as
// an inventory, and puts what Amass holds into its CMDB: as files its
// import sets load, or through its Identification and Reconciliation
// Engine, to which only what the CMDB was read to lack is sent. That
// engine, by the instance's own rules, decides whether an item becomes a
// new record or matches one it has; this package deletes nothing and has
// no call that replaces a record.
package servicenow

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
	// pageSize is how many records one request asks for.
	pageSize = 1000
	// maxRecords bounds what is read of one table.
	maxRecords = 2_000_000
	// batchSize is how many items one request gives the engine.
	batchSize = 100
	// requestTimeout bounds one request.
	requestTimeout = 120 * time.Second
	// maxAnswer is how much of an answer is read, and maxRefusal how much
	// of a refusal is reported.
	maxAnswer  = 128 << 20
	maxRefusal = 500
)

// Auth is how a client proves who it is: an OAuth access token, or else a
// user's name and password.
type Auth struct {
	Token    string
	Username string
	Password string
}

// Client talks to one ServiceNow instance.
type Client struct {
	base string
	auth string
	// HTTP makes the requests; nil is a client with a timeout.
	HTTP *http.Client
}

// New makes a client for the instance at an address, such as
// https://example.service-now.com. The address must be https, so that the
// credentials are not sent in the clear; only this machine itself may be
// http.
func New(address string, auth Auth) (*Client, error) {
	address = strings.TrimSpace(address)
	if address == "" {
		return nil, errors.New("servicenow is not set up: the configuration's options.export.servicenow lacks url")
	}
	if err := export.SafeAddress(address); err != nil {
		return nil, fmt.Errorf("servicenow url: %w", err)
	}
	c := &Client{base: strings.TrimRight(address, "/")}
	token, user, password := strings.TrimSpace(auth.Token), strings.TrimSpace(auth.Username), auth.Password
	switch {
	case token != "":
		c.auth = "Bearer " + token
	case user != "" && password != "":
		c.auth = "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
	default:
		return nil, errors.New("servicenow is not set up: store a user's name and password with amass secrets " +
			"set -set " + export.CredentialSet + " ServiceNow username (and password), or an OAuth token as apikey")
	}
	return c, nil
}

// do makes one request of the API and returns the answer. An answer that
// is not a success is an error with its status and the start of what it
// says, never the credentials.
func (c *Client) do(ctx context.Context, method, path string, query url.Values, body any) ([]byte, error) {
	var payload io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		payload = bytes.NewReader(data)
	}
	address := c.base + "/api/now/" + strings.TrimPrefix(path, "/")
	if len(query) > 0 {
		address += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, address, payload)
	if err != nil {
		return nil, err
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
			return nil, fmt.Errorf("servicenow (%s) did not answer: %w", req.URL.Host, uerr.Err)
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
		return nil, fmt.Errorf("servicenow answered %s to %s %s: %s", resp.Status, method, req.URL.Path, said)
	}
	return answer, nil
}

// table reads the records of a table, a page at a time in the order of
// their IDs, with only the fields named and each reference as what it
// displays: display is true, or all to have each field's stored value
// too.
func (c *Client) table(ctx context.Context, name string, fields []string, display string) ([]map[string]any, error) {
	var out []map[string]any
	for offset := 0; offset < maxRecords; {
		query := url.Values{
			"sysparm_fields":                 {strings.Join(fields, ",")},
			"sysparm_display_value":          {display},
			"sysparm_exclude_reference_link": {"true"},
			"sysparm_query":                  {"ORDERBYsys_id"},
			"sysparm_limit":                  {strconv.Itoa(pageSize)},
			"sysparm_offset":                 {strconv.Itoa(offset)},
		}
		answer, err := c.do(ctx, http.MethodGet, "table/"+url.PathEscape(name), query, nil)
		if err != nil {
			return nil, err
		}
		var page struct {
			Result []map[string]any `json:"result"`
		}
		if err := json.Unmarshal(answer, &page); err != nil {
			return nil, fmt.Errorf("servicenow's answer for the table %s is not a list of records: %w", name, err)
		}
		// an instance may give fewer records a page than were asked for,
		// so only a page with none is the end
		if len(page.Result) == 0 {
			break
		}
		out = append(out, page.Result...)
		offset += len(page.Result)
	}
	return out, nil
}

// text is a field of a record as text: text as written, and a reference
// given as an object as what it displays.
// stored is a field's value as the instance stores it, not as it is
// shown: a date in its own format and in UTC, whatever the user's
// settings, when the table was read with both (sysparm_display_value=all).
func stored(v any) string {
	if t, ok := v.(map[string]any); ok {
		if s, ok := t["value"].(string); ok {
			return strings.TrimSpace(s)
		}
		return ""
	}
	return text(v)
}

func text(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case map[string]any:
		for _, key := range []string{"display_value", "value"} {
			if s, ok := t[key].(string); ok && s != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}
