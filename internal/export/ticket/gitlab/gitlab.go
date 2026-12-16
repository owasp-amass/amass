// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package gitlab keeps Amass's tickets as issues of a GitLab project, on
// gitlab.com or an instance of one's own: it finds an issue by the
// ticket's key, which it carries as a label, creates one, adds notes to
// it, and closes it when the settings say to.
package gitlab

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
	"github.com/owasp-amass/amass/v5/internal/export/ticket"
)

// Name names GitLab in -to, and its settings in the configuration
// (options.export.gitlab).
const Name = "gitlab"

// CredentialSource is the name its token is stored under: amass secrets
// set -set export GitLab apikey.
const CredentialSource = "GitLab"

// Label marks every issue Amass makes.
const Label = "amass"

// DefaultURL is gitlab.com.
const DefaultURL = "https://gitlab.com"

const (
	requestTimeout = 60 * time.Second
	maxAnswer      = 8 << 20
	maxRefusal     = 400
)

// Settings names the settings of options.export.gitlab: project, the
// project's path (group/project) or its number; url, the instance's
// address when it is not gitlab.com; and close, true when Amass is to
// close the issues whose findings are gone. None is a secret.
func Settings() []string { return []string{"project", "url", "close"} }

// Client keeps tickets in one project.
type Client struct {
	base, project, token string
	closes               bool
	// HTTP makes the requests; nil is a client with a timeout.
	HTTP *http.Client
}

// New checks the settings and the token and makes the client. The
// address must be https, so that the token is never sent in the clear;
// only this machine itself may be http.
func New(settings map[string]string, token string) (*Client, error) {
	project := strings.Trim(strings.TrimSpace(settings["project"]), "/")
	if project == "" || strings.ContainsAny(project, "?# ") || strings.Contains(project, "..") {
		return nil, fmt.Errorf("options.export.%s project is a project's path, such as acme/security, or its "+
			"number, not %q", Name, project)
	}
	base := strings.TrimRight(strings.TrimSpace(settings["url"]), "/")
	if base == "" {
		base = DefaultURL
	}
	if err := export.SafeAddress(base); err != nil {
		return nil, fmt.Errorf("options.export.%s url: %w", Name, err)
	}
	var closes bool
	switch strings.ToLower(strings.TrimSpace(settings["close"])) {
	case "", "false", "no":
	case "true", "yes":
		closes = true
	default:
		return nil, fmt.Errorf("options.export.%s close is true or false, not %q", Name, settings["close"])
	}
	if token = strings.TrimSpace(token); token == "" {
		return nil, fmt.Errorf("no token for GitLab: store one with the api scope with amass secrets set -set %s "+
			"%s apikey", export.CredentialSet, CredentialSource)
	}
	return &Client{base: strings.TrimSuffix(base, "/api/v4"), project: project, token: token, closes: closes}, nil
}

// Label is how a ticket's issues are shown.
func (c *Client) Label() string { return "GitLab " + c.project }

// Find looks for the issue labeled with a ticket's key, open or closed,
// and returns its number in the project, its address, and whether it is
// closed.
func (c *Client) Find(ctx context.Context, key string) (id, shown string, closed bool, err error) {
	if !strings.HasPrefix(key, ticket.KeyPrefix) || strings.ContainsAny(key, ",/?# ") {
		return "", "", false, fmt.Errorf("%q is not a ticket's key", key)
	}
	q := url.Values{"labels": {key}, "scope": {"all"}, "per_page": {"2"}, "order_by": {"created_at"},
		"sort": {"asc"}}
	var found []struct {
		IID   int    `json:"iid"`
		URL   string `json:"web_url"`
		State string `json:"state"`
	}
	if err := c.do(ctx, http.MethodGet, c.projectPath()+"/issues?"+q.Encode(), nil, &found); err != nil {
		return "", "", false, err
	}
	if len(found) == 0 {
		return "", "", false, nil
	}
	return strconv.Itoa(found[0].IID), found[0].URL, found[0].State == "closed", nil
}

// Create makes a ticket's issue, labeled with its key and Label.
func (c *Client) Create(ctx context.Context, t ticket.Ticket) (id, shown string, err error) {
	body := map[string]string{"title": t.Summary(),
		"description": ticket.Markdown(t.Paragraphs(), t.Listed(), t.Closing()), "labels": Label + "," + t.Key}
	var made struct {
		IID int    `json:"iid"`
		URL string `json:"web_url"`
	}
	if err := c.do(ctx, http.MethodPost, c.projectPath()+"/issues", body, &made); err != nil {
		return "", "", err
	}
	if made.IID == 0 {
		return "", "", errors.New("gitlab created an issue and did not say which")
	}
	return strconv.Itoa(made.IID), made.URL, nil
}

// Note adds a note to an issue: a line, and under it a list when there is
// one.
func (c *Client) Note(ctx context.Context, id, text string, list []string) error {
	if n, err := strconv.Atoi(id); err != nil || n <= 0 {
		return fmt.Errorf("%q is not an issue's number", id)
	}
	return c.do(ctx, http.MethodPost, c.projectPath()+"/issues/"+id+"/notes",
		map[string]string{"body": ticket.Markdown([]string{text}, list, "")}, nil)
}

// Closes reports whether the settings have Amass close the issues whose
// findings are gone.
func (c *Client) Closes() bool { return c.closes }

// Close adds a note to an issue and closes it.
func (c *Client) Close(ctx context.Context, id, text string) error {
	if !c.closes {
		return fmt.Errorf("options.export.%s close is not true: Amass does not close issues", Name)
	}
	if err := c.Note(ctx, id, text, nil); err != nil {
		return err
	}
	return c.do(ctx, http.MethodPut, c.projectPath()+"/issues/"+id, map[string]string{"state_event": "close"}, nil)
}

// projectPath is the project's API path: its path is one segment, its
// slashes escaped.
func (c *Client) projectPath() string {
	return "/api/v4/projects/" + url.PathEscape(c.project)
}

// do makes one request of the API and decodes its answer. A refusal is
// an error with its status and what GitLab says, never the token.
func (c *Client) do(ctx context.Context, method, path string, body, into any) error {
	var payload io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		payload = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, payload)
	if err != nil {
		return err
	}
	req.Header.Set("PRIVATE-TOKEN", c.token)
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
			return fmt.Errorf("gitlab (%s) did not answer: %w", req.URL.Host, uerr.Err)
		}
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var refusal struct {
			Message json.RawMessage `json:"message"`
			Error   string          `json:"error"`
		}
		said := strings.Join(strings.Fields(string(answer)), " ")
		if json.Unmarshal(answer, &refusal) == nil {
			switch {
			case len(refusal.Message) > 0:
				var text string
				if json.Unmarshal(refusal.Message, &text) != nil {
					text = string(refusal.Message)
				}
				said = text
			case refusal.Error != "":
				said = refusal.Error
			}
		}
		if len(said) > maxRefusal {
			said = said[:maxRefusal] + "…"
		}
		return fmt.Errorf("gitlab answered %s to %s %s: %s", resp.Status, method, req.URL.Path, said)
	}
	if into == nil {
		return nil
	}
	if err := json.Unmarshal(answer, into); err != nil {
		return fmt.Errorf("gitlab's answer to %s %s does not read: %w", method, req.URL.Path, err)
	}
	return nil
}

// Check asks GitLab for the project, with the token: it changes nothing.
func (c *Client) Check(ctx context.Context) error {
	var p struct {
		ID int `json:"id"`
	}
	if err := c.do(ctx, http.MethodGet, c.projectPath(), nil, &p); err != nil {
		return err
	}
	if p.ID == 0 {
		return fmt.Errorf("gitlab did not answer for the project %s", c.project)
	}
	return nil
}
