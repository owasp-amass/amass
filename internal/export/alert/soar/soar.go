// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package soar sends a subject's new findings to Splunk SOAR through its
// REST API: one container a finding, holding one artifact for the asset
// it is about, under the finding's fingerprint as its source data
// identifier, so that SOAR keeps one container for it however often it is
// told. A finding that is gone closes its container when the settings
// allow it.
package soar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/alert"
)

// Name names Splunk SOAR in -to, and its settings in the configuration
// (options.export.soar).
const Name = "soar"

// CredentialSource is the name the automation user's token is stored
// under: amass secrets set -set export SOAR apikey.
const CredentialSource = "SOAR"

// DefaultLabel is the label containers are given when the settings name
// none; SOAR's own default is the same.
const DefaultLabel = "events"

const (
	// maxName is the most a container's name is given.
	maxName = 200
	// maxReply bounds what is read of an answer, and maxRefusal what of a
	// refusal is repeated in an error.
	maxReply   = 1 << 20
	maxRefusal = 300
	timeout    = 30 * time.Second
)

// Settings names the settings of options.export.soar: url, the SOAR
// instance (required); label, the label containers are given (events when
// not given); tenant, the tenant they belong to where tenants are on; and
// resolve, "true" to close the container of a finding that is gone. None
// is a secret.
func Settings() []string { return []string{"url", "label", "tenant", "resolve"} }

// Client sends findings to one SOAR instance.
type Client struct {
	base, token, label, tenant string
	resolve                    bool
	// HTTP makes the requests; nil is a client with a timeout.
	HTTP *http.Client
}

// New checks the settings and the token and makes the client.
func New(settings map[string]string, token string) (*Client, error) {
	c := &Client{token: strings.TrimSpace(token), label: DefaultLabel}
	base := strings.TrimRight(strings.TrimSpace(settings["url"]), "/")
	if base == "" {
		return nil, fmt.Errorf("options.export.%s needs url: the address of the SOAR instance", Name)
	}
	if err := export.SafeAddress(base); err != nil {
		return nil, fmt.Errorf("options.export.%s url: %w", Name, err)
	}
	c.base = base
	if v := strings.TrimSpace(settings["label"]); v != "" {
		c.label = v
	}
	if v := strings.TrimSpace(settings["tenant"]); v != "" {
		if _, err := strconv.Atoi(v); err != nil {
			return nil, fmt.Errorf("options.export.%s tenant is the tenant's number, not %q", Name, v)
		}
		c.tenant = v
	}
	if v := strings.TrimSpace(settings["resolve"]); v != "" {
		on, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("options.export.%s resolve is \"true\" or \"false\", not %q", Name, v)
		}
		c.resolve = on
	}
	if c.token == "" {
		return nil, fmt.Errorf("no token for Splunk SOAR: store an automation user's token with amass secrets set "+
			"-set %s %s apikey", export.CredentialSet, CredentialSource)
	}
	return c, nil
}

// Send creates a container for each item and returns how many were taken:
// all of them, or those before one that failed. A finding SOAR already
// holds a container for is taken as it is.
func (c *Client) Send(ctx context.Context, subject string, items []alert.Item) (int, error) {
	for i, it := range items {
		var reply struct {
			ID       int    `json:"id"`
			Existing int    `json:"existing_container_id"`
			Message  string `json:"message"`
		}
		status, err := c.do(ctx, http.MethodPost, "/rest/container", c.container(subject, it), &reply)
		switch {
		case err == nil && reply.ID != 0:
		case reply.Existing != 0:
			// told before: SOAR keeps the one it has
		case err != nil:
			return i, err
		default:
			return i, fmt.Errorf("the SOAR instance answered %d without a container: %s", status, cut(reply.Message))
		}
	}
	return len(items), nil
}

// container is the container of one finding, with its artifact.
func (c *Client) container(subject string, it alert.Item) map[string]any {
	name := it.Headline() + " (" + subject + ")"
	if len(name) > maxName {
		// a cut may fall inside a character: what is left of it is dropped
		name = strings.ToValidUTF8(name[:maxName], "")
	}
	var desc []string
	for _, s := range []string{it.Detail, it.Fix} {
		if s != "" {
			desc = append(desc, s)
		}
	}
	data := map[string]any{"subject": subject, "fingerprint": it.Fingerprint, "rule": it.Rule}
	for k, v := range map[string]string{"via": it.Via, "vulnerability": it.Vulnerability, "detail": it.Detail,
		"fix": it.Fix} {
		if v != "" {
			data[k] = v
		}
	}
	if it.Count > 0 {
		data["count"] = it.Count
	}
	artifact := map[string]any{"name": "Amass finding", "label": "event", "severity": severity(it.Severity),
		"source_data_identifier": it.Fingerprint, "cef": cef(subject, it), "data": data}
	box := map[string]any{"name": name, "label": c.label, "severity": severity(it.Severity),
		"source_data_identifier": it.Fingerprint, "description": strings.Join(desc, "\n\n"), "data": data,
		"artifacts": []any{artifact}}
	if c.tenant != "" {
		n, _ := strconv.Atoi(c.tenant)
		box["tenant_id"] = n
	}
	return box
}

// cef holds the finding's asset in the Common Event Format field SOAR's
// playbooks look for it in: an address, a URL or a host name, and the
// rule and vulnerability in custom strings.
func cef(subject string, it alert.Item) map[string]any {
	out := map[string]any{"msg": it.Headline(), "cs1Label": "rule", "cs1": it.Rule, "cs3Label": "subject",
		"cs3": subject}
	if it.Vulnerability != "" {
		out["cs2Label"], out["cs2"] = "vulnerability", it.Vulnerability
	}
	asset := it.Asset
	switch {
	case asset == "":
	case net.ParseIP(asset) != nil:
		out["destinationAddress"] = asset
	case strings.Contains(asset, "://"):
		out["requestURL"] = asset
	case hostName(asset):
		out["destinationDnsDomain"] = asset
	default:
		out["cs4Label"], out["cs4"] = "asset", asset
	}
	if host, port, err := net.SplitHostPort(it.Via); err == nil {
		if net.ParseIP(host) != nil {
			out["destinationAddress"] = host
		} else if _, ok := out["destinationDnsDomain"]; !ok && hostName(host) {
			out["destinationDnsDomain"] = host
		}
		if p, err := strconv.Atoi(port); err == nil {
			out["destinationPort"] = p
		}
	}
	return out
}

// hostName reports whether s is written as a host name: labels of
// letters, digits and hyphens with dots between, and no spaces.
func hostName(s string) bool {
	if !strings.Contains(s, ".") || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, r := range label {
			if !hostRune(r) {
				return false
			}
		}
	}
	return true
}

// hostRune reports whether r may be in a host name's label.
func hostRune(r rune) bool {
	switch {
	case r == '-', r == '_':
		return true
	case r >= '0' && r <= '9', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		return true
	}
	return false
}

// Resolve closes the containers of findings that are gone, by their
// fingerprints, when the settings allow it; otherwise it does nothing. It
// returns how many findings it closed containers for.
func (c *Client) Resolve(ctx context.Context, _ string, prints []string) (int, error) {
	if !c.resolve {
		return 0, nil
	}
	for i, fp := range prints {
		q := url.Values{}
		q.Set("_filter_source_data_identifier", strconv.Quote(fp))
		q.Set("_filter_label", strconv.Quote(c.label))
		var found struct {
			Data []struct {
				ID     int    `json:"id"`
				Status string `json:"status"`
			} `json:"data"`
		}
		if _, err := c.do(ctx, http.MethodGet, "/rest/container?"+q.Encode(), nil, &found); err != nil {
			return i, err
		}
		for _, box := range found.Data {
			if strings.EqualFold(box.Status, "closed") {
				continue
			}
			path := "/rest/container/" + strconv.Itoa(box.ID)
			if _, err := c.do(ctx, http.MethodPost, path, map[string]any{"status": "closed"}, nil); err != nil {
				return i, err
			}
		}
	}
	return len(prints), nil
}

// Check asks SOAR for one container, which changes nothing: it answers
// whether the instance is there and takes the token.
func (c *Client) Check(ctx context.Context) error {
	_, err := c.do(ctx, http.MethodGet, "/rest/container?page_size=1", nil, nil)
	return err
}

// do makes one request with the token and decodes the answer into out,
// when out is not nil. An answer that is not 2xx is an error, but its body
// is still decoded, so that a refusal SOAR explains can be read.
func (c *Client) do(ctx context.Context, method, path string, body, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return 0, errors.New("the SOAR address is not one a request can be sent to")
	}
	req.Header.Set("ph-auth-token", c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "amass-export")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			return 0, fmt.Errorf("%s did not answer: %w", req.URL.Host, uerr.Err)
		}
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, maxReply))
	if out != nil && len(reply) > 0 {
		_ = json.Unmarshal(reply, out)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var said struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(reply, &said)
		if said.Message == "" {
			said.Message = strings.Join(strings.Fields(string(reply)), " ")
		}
		return resp.StatusCode, fmt.Errorf("%s answered %s: %s", req.URL.Host, resp.Status, cut(said.Message))
	}
	return resp.StatusCode, nil
}

// cut shortens a refusal to repeat in an error.
func cut(s string) string {
	if len(s) <= maxRefusal {
		return s
	}
	s = s[:maxRefusal]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s + "…"
}

// severity is SOAR's severity for one of Amass's: high, medium or low.
func severity(amass string) string {
	switch amass {
	case export.SeverityHigh:
		return "high"
	case export.SeverityMedium:
		return "medium"
	}
	return "low"
}
