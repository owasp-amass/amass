// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package misp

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
	requestTimeout = 2 * time.Minute
	maxAnswer      = 32 << 20
	maxRefusal     = 500
)

// Settings are the settings of options.export.misp: where the instance
// is, who the event reaches, and the sharing group it reaches when that
// is a sharing group.
func Settings() []string { return []string{"url", "distribution", "sharing_group"} }

// ReadOptions reads the distribution the settings give: 0 (your
// organisation only) when they give none.
func ReadOptions(settings map[string]string) (Options, error) {
	opt := Options{Distribution: YourOrganisation, SharingGroup: strings.TrimSpace(settings["sharing_group"])}
	if d := strings.TrimSpace(settings["distribution"]); d != "" {
		n, err := strconv.Atoi(d)
		if err != nil {
			return opt, fmt.Errorf("options.export.%s distribution %q is not a number from 0 to 4", Name, d)
		}
		opt.Distribution = n
	}
	return opt, opt.Check()
}

// Client puts events into one instance.
type Client struct {
	base, key string
	// HTTP makes the requests; nil is a client with a timeout.
	HTTP *http.Client
}

// New makes a client for the instance the settings name, with an API key.
// The address must be https, so that the key is never sent in the clear;
// only this machine itself may be http.
func New(settings map[string]string, key string) (*Client, error) {
	base := strings.TrimRight(strings.TrimSpace(settings["url"]), "/")
	if base == "" {
		return nil, fmt.Errorf("options.export.%s lacks url: the instance's address", Name)
	}
	if err := export.SafeAddress(base); err != nil {
		return nil, fmt.Errorf("options.export.%s url: %w", Name, err)
	}
	if key = strings.TrimSpace(key); key == "" {
		return nil, fmt.Errorf("no API key for MISP: store one with amass secrets set -set %s %s apikey",
			export.CredentialSet, CredentialSource)
	}
	return &Client{base: base, key: key}, nil
}

// Result says what became of an event: whether it was made or updated,
// and how many attributes it was given.
type Result struct {
	Created    bool
	EventID    string
	Attributes int
}

// Put creates the subject's event, or updates it when the instance holds
// it: the attributes it lacks are added and those it holds are kept, so a
// run adds what is new and never removes anything. The event is not
// published.
func (c *Client) Put(ctx context.Context, e Event) (Result, error) {
	res := Result{Attributes: len(e.Event.Attribute)}
	var held struct {
		Event struct {
			ID string `json:"id"`
		} `json:"Event"`
	}
	status, err := c.do(ctx, http.MethodGet, "/events/view/"+url.PathEscape(e.Event.UUID), nil, &held)
	switch {
	case status == http.StatusNotFound || (status == http.StatusForbidden && err != nil):
		// MISP answers an event it does not hold with 404, or with 403
		// "Invalid event" on older releases
		var made struct {
			Event struct {
				ID string `json:"id"`
			} `json:"Event"`
		}
		if _, err := c.do(ctx, http.MethodPost, "/events/add", e, &made); err != nil {
			return res, err
		}
		res.Created, res.EventID = true, made.Event.ID
		return res, nil
	case err != nil:
		return res, err
	}
	res.EventID = held.Event.ID
	if _, err := c.do(ctx, http.MethodPost, "/events/edit/"+url.PathEscape(e.Event.UUID), e, nil); err != nil {
		return res, err
	}
	return res, nil
}

// do makes one request and decodes its answer, returning the status. A
// refusal is an error with its status and what MISP says, never the key.
func (c *Client) do(ctx context.Context, method, path string, body, into any) (int, error) {
	var payload io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		payload = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, payload)
	if err != nil {
		return 0, err
	}
	// MISP takes the key itself, with no scheme before it
	req.Header.Set("Authorization", c.key)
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
			return 0, fmt.Errorf("MISP (%s) did not answer: %w", req.URL.Host, uerr.Err)
		}
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var refusal struct {
			Name    string          `json:"name"`
			Message string          `json:"message"`
			Errors  json.RawMessage `json:"errors"`
		}
		said := strings.Join(strings.Fields(string(answer)), " ")
		if json.Unmarshal(answer, &refusal) == nil && (refusal.Name != "" || refusal.Message != "") {
			said = strings.TrimSpace(refusal.Name + " " + refusal.Message)
			if len(refusal.Errors) > 0 && string(refusal.Errors) != "null" {
				said += " " + strings.Join(strings.Fields(string(refusal.Errors)), " ")
			}
		}
		if len(said) > maxRefusal {
			said = said[:maxRefusal] + "…"
		}
		return resp.StatusCode, fmt.Errorf("MISP answered %s to %s %s: %s", resp.Status, method, req.URL.Path, said)
	}
	if into == nil {
		return resp.StatusCode, nil
	}
	if err := json.Unmarshal(answer, into); err != nil {
		return resp.StatusCode, fmt.Errorf("MISP's answer to %s %s is not an event: %w", method, req.URL.Path, err)
	}
	return resp.StatusCode, nil
}

// Check asks MISP for its version, with the key: it changes nothing.
func (c *Client) Check(ctx context.Context) error {
	var v struct {
		Version string `json:"version"`
	}
	if _, err := c.do(ctx, http.MethodGet, "/servers/getVersion", nil, &v); err != nil {
		return err
	}
	if v.Version == "" {
		return errors.New("MISP did not say its version")
	}
	return nil
}
