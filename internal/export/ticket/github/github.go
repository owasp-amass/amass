// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package github keeps Amass's tickets as issues of a GitHub repository,
// on github.com or GitHub Enterprise Server: it finds an issue by the
// ticket's key, which it carries as a label, creates one, comments on
// it, and closes it when the settings say to.
package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/ticket"
)

// Name names GitHub in -to, and its settings in the configuration
// (options.export.github).
const Name = "github"

// CredentialSource is the name its token is stored under: amass secrets
// set -set export GitHub apikey.
const CredentialSource = "GitHub"

// Label marks every issue Amass makes.
const Label = "amass"

// DefaultAPI is github.com's API; GitHub Enterprise Server's is
// https://<host>/api/v3.
const DefaultAPI = "https://api.github.com"

const (
	requestTimeout = 60 * time.Second
	maxAnswer      = 8 << 20
	maxRefusal     = 400
)

// Settings names the settings of options.export.github: repository, the
// owner/name the issues are kept in; url, the API's address when it is
// not github.com's; and close, true when Amass is to close the issues
// whose findings are gone. None is a secret.
func Settings() []string { return []string{"repository", "url", "close"} }

var repository = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

// Client keeps tickets in one repository.
type Client struct {
	api, repo, token string
	closes           bool
	// HTTP makes the requests; nil is a client with a timeout.
	HTTP *http.Client
}

// New checks the settings and the token and makes the client. The
// address must be https, so that the token is never sent in the clear;
// only this machine itself may be http.
func New(settings map[string]string, token string) (*Client, error) {
	repo := strings.TrimSpace(settings["repository"])
	if !repository.MatchString(repo) || strings.Contains(repo, "..") {
		return nil, fmt.Errorf("options.export.%s repository is the owner and the name of a repository, such as "+
			"acme/security, not %q", Name, repo)
	}
	api := strings.TrimRight(strings.TrimSpace(settings["url"]), "/")
	if api == "" {
		api = DefaultAPI
	}
	if err := export.SafeAddress(api); err != nil {
		return nil, fmt.Errorf("options.export.%s url: %w", Name, err)
	}
	closes, err := readClose(settings["close"])
	if err != nil {
		return nil, err
	}
	if token = strings.TrimSpace(token); token == "" {
		return nil, fmt.Errorf("no token for GitHub: store one allowed to write the repository's issues with "+
			"amass secrets set -set %s %s apikey", export.CredentialSet, CredentialSource)
	}
	return &Client{api: api, repo: repo, token: token, closes: closes}, nil
}

func readClose(v string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "false", "no":
		return false, nil
	case "true", "yes":
		return true, nil
	}
	return false, fmt.Errorf("options.export.%s close is true or false, not %q", Name, v)
}

// Label is how a ticket's issues are shown.
func (c *Client) Label() string { return "GitHub " + c.repo }

// Find looks for the issue labeled with a ticket's key, open or closed,
// and returns its number, its address, and whether it is closed.
func (c *Client) Find(ctx context.Context, key string) (id, shown string, closed bool, err error) {
	if !strings.HasPrefix(key, ticket.KeyPrefix) || strings.ContainsAny(key, ",/?# ") {
		return "", "", false, fmt.Errorf("%q is not a ticket's key", key)
	}
	q := url.Values{"labels": {key}, "state": {"all"}, "per_page": {"10"}, "sort": {"created"}, "direction": {"asc"}}
	var found []struct {
		Number      int             `json:"number"`
		URL         string          `json:"html_url"`
		State       string          `json:"state"`
		PullRequest json.RawMessage `json:"pull_request"`
	}
	if err := c.do(ctx, http.MethodGet, c.repoPath()+"/issues?"+q.Encode(), nil, &found); err != nil {
		return "", "", false, err
	}
	for _, i := range found {
		if len(i.PullRequest) > 0 {
			continue
		}
		return strconv.Itoa(i.Number), i.URL, i.State == "closed", nil
	}
	return "", "", false, nil
}

// Create makes a ticket's issue, labeled with its key and Label.
func (c *Client) Create(ctx context.Context, t ticket.Ticket) (id, shown string, err error) {
	body := map[string]any{"title": t.Summary(), "body": ticket.Markdown(t.Paragraphs(), t.Listed(), t.Closing()),
		"labels": []string{Label, t.Key}}
	var made struct {
		Number int    `json:"number"`
		URL    string `json:"html_url"`
	}
	if err := c.do(ctx, http.MethodPost, c.repoPath()+"/issues", body, &made); err != nil {
		return "", "", err
	}
	if made.Number == 0 {
		return "", "", errors.New("github created an issue and did not say which")
	}
	return strconv.Itoa(made.Number), made.URL, nil
}

// Note comments on an issue: a line, and under it a list when there is
// one.
func (c *Client) Note(ctx context.Context, id, text string, list []string) error {
	if err := checkNumber(id); err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, c.repoPath()+"/issues/"+id+"/comments",
		map[string]string{"body": ticket.Markdown([]string{text}, list, "")}, nil)
}

// Closes reports whether the settings have Amass close the issues whose
// findings are gone.
func (c *Client) Closes() bool { return c.closes }

// Close comments on an issue and closes it as completed.
func (c *Client) Close(ctx context.Context, id, text string) error {
	if !c.closes {
		return fmt.Errorf("options.export.%s close is not true: Amass does not close issues", Name)
	}
	if err := c.Note(ctx, id, text, nil); err != nil {
		return err
	}
	return c.do(ctx, http.MethodPatch, c.repoPath()+"/issues/"+id,
		map[string]string{"state": "closed", "state_reason": "completed"}, nil)
}

func (c *Client) repoPath() string { return "/repos/" + c.repo }

func checkNumber(id string) error {
	if n, err := strconv.Atoi(id); err != nil || n <= 0 {
		return fmt.Errorf("%q is not an issue's number", id)
	}
	return nil
}

// do makes one request of the API and decodes its answer. A refusal is
// an error with its status and what GitHub says, never the token.
func (c *Client) do(ctx context.Context, method, path string, body, into any) error {
	var payload io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		payload = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.api+path, payload)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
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
			return fmt.Errorf("github (%s) did not answer: %w", req.URL.Host, uerr.Err)
		}
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var refusal struct {
			Message string `json:"message"`
		}
		said := strings.Join(strings.Fields(string(answer)), " ")
		if json.Unmarshal(answer, &refusal) == nil && refusal.Message != "" {
			said = refusal.Message
		}
		if len(said) > maxRefusal {
			said = said[:maxRefusal] + "…"
		}
		return fmt.Errorf("github answered %s to %s %s: %s", resp.Status, method, req.URL.Path, said)
	}
	if into == nil {
		return nil
	}
	if err := json.Unmarshal(answer, into); err != nil {
		return fmt.Errorf("github's answer to %s %s does not read: %w", method, req.URL.Path, err)
	}
	return nil
}

// Check asks GitHub for the repository, with the token: it changes
// nothing.
func (c *Client) Check(ctx context.Context) error {
	var repo struct {
		HasIssues bool `json:"has_issues"`
	}
	if err := c.do(ctx, http.MethodGet, c.repoPath(), nil, &repo); err != nil {
		return err
	}
	if !repo.HasIssues {
		return fmt.Errorf("the repository %s has its issues turned off", c.repo)
	}
	return nil
}
