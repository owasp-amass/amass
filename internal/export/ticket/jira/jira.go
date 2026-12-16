// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package jira keeps tickets in a Jira project, on Jira Cloud or on Jira
// Data Center: it finds the issue that carries a ticket's key as a label,
// creates it when there is none, and comments on it. It never edits an
// issue, and moves one only to close it: when the settings name the
// transition that does, for an issue whose findings are gone.
package jira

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
	"regexp"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/ticket"
)

// Name names Jira in -to, and its settings in the configuration
// (options.export.jira).
const Name = "jira"

// CredentialSource is the name its credentials are stored under: amass
// secrets set -set export Jira username, apikey and password. Jira Cloud
// takes the account's email address as username and an API token as
// apikey; Jira Data Center a personal access token as apikey, or a
// username and its password.
const CredentialSource = "Jira"

// The deployments the deployment setting names.
const (
	Cloud      = "cloud"
	DataCenter = "datacenter"
)

const (
	// DefaultIssueType is the type of issue created unless the settings
	// name another.
	DefaultIssueType = "Task"
	// Label is on every issue Amass creates, beside the ticket's key.
	Label = "amass"
	// requestTimeout bounds one request.
	requestTimeout = 60 * time.Second
	// maxReply is how much of an answer is read, and maxRefusal how much
	// of a refusal is reported.
	maxReply   = 1 << 20
	maxRefusal = 500
)

// wikiBlock is the start of a line that wiki markup reads as a heading
// or a quotation.
var wikiBlock = regexp.MustCompile(`(?i)^(h[1-6]|bq)\.`)

// projectKey is what a project's key looks like. It is written into a
// query, so nothing else is taken for one.
var projectKey = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,31}$`)

// Settings names the settings of options.export.jira: url, where the
// site is (https://example.atlassian.net); project, the key of the
// project issues are created in; issue_type, the type of issue, which is
// optional; deployment, cloud (when not set) or datacenter; and
// close_transition, the transition that closes an issue, or its target
// status (Done), when Amass is to close the issues whose findings are
// gone. None is a secret.
func Settings() []string {
	return []string{"url", "project", "issue_type", "deployment", "close_transition"}
}

// Auth is the account requests are made as: on Jira Cloud an email
// address as Username and an API token as Token; on Jira Data Center a
// personal access token as Token, or a Username and its Password.
type Auth struct {
	Username, Token, Password string
}

// Client keeps tickets in one project.
type Client struct {
	root, auth, project, issueType string
	// closeTransition names the transition that closes an issue; none
	// is never to close one
	closeTransition string
	// dataCenter is a Jira Data Center: REST API 2, and text written in
	// its wiki markup
	dataCenter bool
	// HTTP makes the requests; nil is a client with a timeout.
	HTTP *http.Client
}

// New checks the settings and the credentials and makes the client. The
// address must be https, so that the token is never sent in the clear;
// only this machine itself may be http.
func New(settings map[string]string, auth Auth) (*Client, error) {
	get := func(name string) string { return strings.TrimSpace(settings[name]) }
	var missing []string
	for _, name := range []string{"url", "project"} {
		if get(name) == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("options.export.%s lacks %s: where the Jira site is, and the key of the project "+
			"issues are created in", Name, strings.Join(missing, " and "))
	}
	root := strings.TrimRight(get("url"), "/")
	if err := export.SafeAddress(root); err != nil {
		return nil, fmt.Errorf("options.export.%s url: %w", Name, err)
	}
	if !projectKey.MatchString(get("project")) {
		return nil, fmt.Errorf("options.export.%s project is a project's key, such as SEC, not %q", Name, get("project"))
	}
	c := &Client{root: root, project: get("project"), issueType: get("issue_type"),
		closeTransition: get("close_transition")}
	if c.issueType == "" {
		c.issueType = DefaultIssueType
	}
	switch strings.ToLower(get("deployment")) {
	case "", Cloud:
	case DataCenter:
		c.dataCenter = true
	default:
		return nil, fmt.Errorf("options.export.%s deployment is %s or %s, not %q", Name, Cloud, DataCenter,
			get("deployment"))
	}
	var err error
	if c.auth, err = authorization(c.dataCenter, auth); err != nil {
		return nil, err
	}
	return c, nil
}

// authorization is the Authorization header the account is sent as. On
// Jira Data Center a personal access token is used when there is one.
func authorization(dataCenter bool, auth Auth) (string, error) {
	user, token, password := strings.TrimSpace(auth.Username), strings.TrimSpace(auth.Token),
		strings.TrimSpace(auth.Password)
	basic := func(name, secret string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(name+":"+secret))
	}
	switch {
	case !dataCenter && user != "" && token != "":
		return basic(user, token), nil
	case !dataCenter:
		return "", fmt.Errorf("no credentials for Jira Cloud: store the account's email address with amass secrets "+
			"set -set %s %s username, and an API token of the account as its apikey", export.CredentialSet,
			CredentialSource)
	case token != "":
		return "Bearer " + token, nil
	case user != "" && password != "":
		return basic(user, password), nil
	default:
		return "", fmt.Errorf("no credentials for Jira Data Center: store a personal access token with amass "+
			"secrets set -set %s %s apikey, or a username and its password as its username and password",
			export.CredentialSet, CredentialSource)
	}
}

// api is the start of the path of each request: REST API 3 on Jira
// Cloud, 2 on Jira Data Center.
func (c *Client) api() string {
	if c.dataCenter {
		return "/rest/api/2"
	}
	return "/rest/api/3"
}

// Label says what the system is called.
func (c *Client) Label() string { return "Jira" }

// Find looks for the issue that carries a ticket's key: its ID (an issue
// key, such as SEC-12), the same as what it is shown by, and whether it
// is done. No issue is an empty ID. It only reads.
func (c *Client) Find(ctx context.Context, key string) (id, shown string, closed bool, err error) {
	if !strings.HasPrefix(key, ticket.KeyPrefix) || strings.ContainsAny(key, "\"\\ ") {
		return "", "", false, fmt.Errorf("%q is not a ticket's key", key)
	}
	query := map[string]any{"jql": fmt.Sprintf(`project = "%s" AND labels = "%s" ORDER BY created ASC`, c.project, key),
		"maxResults": 2, "fields": []string{"status"}}
	search := "/search/jql"
	if c.dataCenter {
		search = "/search"
	}
	reply, err := c.do(ctx, http.MethodPost, c.api()+search, query)
	if err != nil {
		return "", "", false, err
	}
	var found struct {
		Issues []struct {
			Key    string `json:"key"`
			Fields struct {
				Status struct {
					Category struct {
						Key string `json:"key"`
					} `json:"statusCategory"`
				} `json:"status"`
			} `json:"fields"`
		} `json:"issues"`
	}
	if err := json.Unmarshal(reply, &found); err != nil {
		return "", "", false, errors.New("jira answered a search with what does not read as issues")
	}
	if len(found.Issues) == 0 {
		return "", "", false, nil
	}
	first := found.Issues[0]
	return first.Key, first.Key, first.Fields.Status.Category.Key == "done", nil
}

// Create makes the issue of a ticket, labeled with its key, and returns
// its ID and what it is shown by.
func (c *Client) Create(ctx context.Context, t ticket.Ticket) (id, shown string, err error) {
	doc := c.document(t.Paragraphs(), t.Listed(), t.Closing())
	fields := map[string]any{"project": map[string]string{"key": c.project},
		"issuetype": map[string]string{"name": c.issueType}, "summary": t.Summary(), "description": doc,
		"labels": []string{Label, t.Key}}
	reply, err := c.do(ctx, http.MethodPost, c.api()+"/issue", map[string]any{"fields": fields})
	if err != nil {
		return "", "", err
	}
	var made struct {
		Key string `json:"key"`
	}
	if json.Unmarshal(reply, &made) != nil || made.Key == "" {
		return "", "", errors.New("jira created an issue and did not say which")
	}
	return made.Key, made.Key, nil
}

// Note adds a comment to an issue: a line, and under it a list when
// there is one.
func (c *Client) Note(ctx context.Context, id, text string, list []string) error {
	_, err := c.do(ctx, http.MethodPost, c.api()+"/issue/"+url.PathEscape(id)+"/comment",
		map[string]any{"body": c.document([]string{text}, list, "")})
	return err
}

// Closes reports whether the settings have Amass close the issues whose
// findings are gone.
func (c *Client) Closes() bool { return c.closeTransition != "" }

// Close comments on an issue and closes it with the transition the
// settings name, matched by its name or the status it goes to. The
// transition is looked for before the comment is written, so that an
// issue it cannot close is left as it was.
func (c *Client) Close(ctx context.Context, id, text string) error {
	if !c.Closes() {
		return errors.New("options.export.jira names no close_transition: Amass does not close issues")
	}
	if id == "" || strings.ContainsAny(id, "/?# ") {
		return fmt.Errorf("%q is not an issue's key", id)
	}
	path := c.api() + "/issue/" + url.PathEscape(id) + "/transitions"
	reply, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	var offered struct {
		Transitions []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
			To   struct {
				Name string `json:"name"`
			} `json:"to"`
		} `json:"transitions"`
	}
	if err := json.Unmarshal(reply, &offered); err != nil {
		return errors.New("jira answered a request for transitions with what does not read as them")
	}
	var chosen string
	var names []string
	for _, tr := range offered.Transitions {
		names = append(names, fmt.Sprintf("%q", tr.Name))
		if chosen == "" && (strings.EqualFold(tr.Name, c.closeTransition) ||
			strings.EqualFold(tr.To.Name, c.closeTransition)) {
			chosen = tr.ID
		}
	}
	if chosen == "" {
		return fmt.Errorf("jira offers %s no transition %q (close_transition); it offers %s", id,
			c.closeTransition, strings.Join(names, ", "))
	}
	if err := c.Note(ctx, id, text, nil); err != nil {
		return err
	}
	_, err = c.do(ctx, http.MethodPost, path, map[string]any{"transition": map[string]string{"id": chosen}})
	return err
}

// document writes paragraphs, a list and a closing line as the site
// takes them: Jira Cloud's document format, or Jira Data Center's wiki
// markup.
func (c *Client) document(paragraphs, list []string, closing string) any {
	if c.dataCenter {
		return wiki(paragraphs, list, closing)
	}
	return adf(paragraphs, list, closing)
}

// adf writes paragraphs, a list and a closing line in Atlassian's
// document format. Every piece is plain text: nothing collected can be
// read as markup.
func adf(paragraphs, list []string, closing string) map[string]any {
	text := func(s string) []map[string]any { return []map[string]any{{"type": "text", "text": s}} }
	paragraph := func(s string) map[string]any { return map[string]any{"type": "paragraph", "content": text(s)} }
	var content []map[string]any
	for _, p := range paragraphs {
		if p = strings.TrimSpace(p); p != "" {
			content = append(content, paragraph(p))
		}
	}
	var items []map[string]any
	for _, line := range list {
		if line = strings.TrimSpace(line); line != "" {
			items = append(items, map[string]any{"type": "listItem", "content": []map[string]any{paragraph(line)}})
		}
	}
	if len(items) > 0 {
		content = append(content, map[string]any{"type": "bulletList", "content": items})
	}
	if closing = strings.TrimSpace(closing); closing != "" {
		content = append(content, paragraph(closing))
	}
	return map[string]any{"type": "doc", "version": 1, "content": content}
}

// wiki writes paragraphs, a list and a closing line in Jira Data
// Center's wiki markup. Every character the markup could read as
// formatting, a link, a macro, a mention or a smiley is written as a
// character reference, so nothing collected can be read as markup.
func wiki(paragraphs, list []string, closing string) string {
	var blocks []string
	for _, p := range paragraphs {
		if p = plainWiki(p); p != "" {
			blocks = append(blocks, p)
		}
	}
	var items []string
	for _, line := range list {
		if line = plainWiki(line); line != "" {
			items = append(items, "* "+line)
		}
	}
	if len(items) > 0 {
		blocks = append(blocks, strings.Join(items, "\n"))
	}
	if closing = plainWiki(closing); closing != "" {
		blocks = append(blocks, closing)
	}
	return strings.Join(blocks, "\n\n")
}

// plainWiki is one line of text that wiki markup shows as it is: its
// spaces, line breaks included, made single, and each character that
// means something to the markup written as a character reference. A
// line that would start a heading or a quotation (h1. or bq.) has its
// dot written so too.
func plainWiki(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	block := wikiBlock.FindStringIndex(s)
	var b strings.Builder
	for i, r := range s {
		if strings.ContainsRune(wikiSpecial, r) || (block != nil && i == block[1]-1) {
			fmt.Fprintf(&b, "&#%d;", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// wikiSpecial are the characters wiki markup can read as more than text.
const wikiSpecial = `\*_{}[]|-+^~?!#()&:;<>@=` + "`'\""

// do makes one request and returns what Jira answered. An answer that is
// not a success is an error with its status and the start of what it
// says, never the credentials.
func (c *Client) do(ctx context.Context, method, path string, body any) ([]byte, error) {
	var payload io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		payload = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.root+path, payload)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", c.auth)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "amass-export")
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: requestTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			return nil, fmt.Errorf("jira (%s) did not answer: %w", req.URL.Host, uerr.Err)
		}
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, maxReply))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		said := strings.Join(strings.Fields(string(reply)), " ")
		if len(said) > maxRefusal {
			said = said[:maxRefusal] + "…"
		}
		return nil, fmt.Errorf("jira answered %s to %s %s: %s", resp.Status, method, req.URL.Path, said)
	}
	return reply, nil
}

// Check asks Jira who the account is and for the project: it changes
// nothing.
func (c *Client) Check(ctx context.Context) error {
	if _, err := c.do(ctx, http.MethodGet, c.api()+"/myself", nil); err != nil {
		return err
	}
	_, err := c.do(ctx, http.MethodGet, c.api()+"/project/"+url.PathEscape(c.project), nil)
	return err
}
