// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package faraday

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
)

// Name names Faraday in -to, and its settings in the configuration
// (options.export.faraday).
const Name = "faraday"

// CredentialSource is the name its account is stored under: amass
// secrets set -set export Faraday username, and Faraday password.
const CredentialSource = "Faraday"

const (
	// requestTimeout bounds one request, maxReply how much of an answer
	// is read, and maxRefusal how much of a refusal is reported.
	requestTimeout = time.Minute
	maxReply       = 1 << 20
	maxRefusal     = 500
)

// workspaceName is what a workspace's name looks like.
var workspaceName = regexp.MustCompile(`^[a-z0-9][a-z0-9_$()+-]{0,249}$`)

// Settings names the settings of options.export.faraday: where Faraday
// is, and the name of the workspace findings are sent to. Neither is a
// secret.
func Settings() []string { return []string{"url", "workspace"} }

// Client sends reports to one workspace.
type Client struct {
	root, workspace, user, password string
	// HTTP makes the requests; nil is a client with a timeout. Its
	// cookies are not used: signing in keeps its own.
	HTTP *http.Client
}

// New checks the settings and the account and makes the client. The
// address must be https, so that the password is never sent in the
// clear; only this machine itself may be http.
func New(settings map[string]string, user, password string) (*Client, error) {
	root := strings.TrimRight(strings.TrimSpace(settings["url"]), "/")
	workspace := strings.TrimSpace(settings["workspace"])
	if root == "" || workspace == "" {
		return nil, fmt.Errorf("options.export.%s needs url and workspace: where Faraday is, and the name of the "+
			"workspace findings are sent to", Name)
	}
	if err := export.SafeAddress(root); err != nil {
		return nil, fmt.Errorf("options.export.%s url: %w", Name, err)
	}
	if !workspaceName.MatchString(workspace) {
		return nil, fmt.Errorf("options.export.%s workspace %q is not a workspace's name: Faraday's are lower-case "+
			"letters, digits and _ $ ( ) + -", Name, workspace)
	}
	if user == "" || password == "" {
		return nil, fmt.Errorf("no account for Faraday: store one with amass secrets set -set %s %s username, and "+
			"again with password", export.CredentialSet, CredentialSource)
	}
	return &Client{root: root, workspace: workspace, user: user, password: password}, nil
}

// Label says where the findings go.
func (c *Client) Label() string { return "Faraday workspace " + c.workspace }

// Check signs in and asks Faraday for the workspace. It changes nothing.
func (c *Client) Check(ctx context.Context) error {
	token, err := c.signIn(ctx)
	if err != nil {
		return err
	}
	_, err = c.do(ctx, c.client(), http.MethodGet, "/_api/v3/ws/"+url.PathEscape(c.workspace), token, nil)
	return err
}

// Send signs in and gives Faraday the report, as Faraday's own command
// line gives it a report it has read, and returns the number Faraday
// gave the import. command says what made the report, and at when.
//
// Faraday takes it as an import, in the background, as it takes any
// tool's report: a host, a service or a vulnerability it does not hold
// is created. A vulnerability it holds, told by its name, description
// and host or service, is kept as it is but for what an import always
// does to one: its last detection is now, one that was closed is opened
// again unless it is a false positive, and its custom fields are
// replaced. Nothing is closed and nothing is deleted.
func (c *Client) Send(ctx context.Context, r Report, at time.Time, command string) (int, error) {
	token, err := c.signIn(ctx)
	if err != nil {
		return 0, err
	}
	hosts := r.Hosts
	if hosts == nil {
		hosts = []Host{}
	}
	body, err := json.Marshal(map[string]any{"hosts": hosts, "command": map[string]any{"tool": "amass",
		"command": "amass", "params": command, "user": c.user, "hostname": "", "import_source": "report",
		"start_date": at.UTC().Format("2006-01-02T15:04:05.000000"), "duration": 0}})
	if err != nil {
		return 0, err
	}
	reply, err := c.do(ctx, c.client(), http.MethodPost, "/_api/v3/ws/"+url.PathEscape(c.workspace)+"/bulk_create",
		token, body)
	if err != nil {
		return 0, err
	}
	var made struct {
		Command int `json:"command_id"`
	}
	_ = json.Unmarshal(reply, &made)
	return made.Command, nil
}

// client is what makes the requests that carry a token.
func (c *Client) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: requestTimeout}
}

// signIn gives Faraday the account and asks it for a token, as its own
// command line does: the session that signing in opens is used for that
// one question and then dropped.
func (c *Client) signIn(ctx context.Context) (string, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return "", err
	}
	session := &http.Client{Timeout: requestTimeout, Jar: jar}
	if c.HTTP != nil {
		session.Transport, session.Timeout = c.HTTP.Transport, c.HTTP.Timeout
	}
	account, err := json.Marshal(map[string]string{"email": c.user, "password": c.password})
	if err != nil {
		return "", err
	}
	if _, err := c.do(ctx, session, http.MethodPost, "/_api/login", "", account); err != nil {
		var second *secondFactor
		if errors.As(err, &second) {
			return "", fmt.Errorf("%s asks the account for a second factor, which Amass cannot give: use an account "+
				"without one for exports", c.host())
		}
		return "", fmt.Errorf("signing in to Faraday: %w", err)
	}
	reply, err := c.do(ctx, session, http.MethodGet, "/_api/v3/token", "", nil)
	if err != nil {
		return "", fmt.Errorf("asking Faraday for a token: %w", err)
	}
	token := strings.Trim(strings.TrimSpace(string(reply)), `"`)
	if token == "" || strings.ContainsAny(token, " \r\n<>") {
		return "", fmt.Errorf("%s did not answer with a token", c.host())
	}
	return token, nil
}

// host is Faraday's host, for a message.
func (c *Client) host() string {
	if u, err := url.Parse(c.root); err == nil && u.Host != "" {
		return u.Host
	}
	return "Faraday"
}

// secondFactor is Faraday's answer to an account that must confirm with
// a second factor.
type secondFactor struct{}

func (*secondFactor) Error() string { return "a second factor is asked for" }

// do makes one request and returns what Faraday answered. An answer
// that is not a success is an error with its status and the start of
// what it says, never the password or the token.
func (c *Client) do(ctx context.Context, client *http.Client, method, path, token string, body []byte) ([]byte, error) {
	var send io.Reader
	if body != nil {
		send = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.root+path, send)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "amass-export")
	if token != "" {
		req.Header.Set("Authorization", "Token "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			return nil, fmt.Errorf("%s did not answer: %w", req.URL.Host, uerr.Err)
		}
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, maxReply))
	switch {
	case resp.StatusCode == http.StatusAccepted && path == "/_api/login":
		return nil, &secondFactor{}
	case resp.StatusCode == http.StatusNotFound && token != "":
		return nil, fmt.Errorf("%s has no workspace %s that this account can use", req.URL.Host, c.workspace)
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		said := strings.Join(strings.Fields(string(reply)), " ")
		if len(said) > maxRefusal {
			said = said[:maxRefusal] + "…"
		}
		return nil, fmt.Errorf("%s answered %s: %s", req.URL.Host, resp.Status, said)
	}
	return reply, nil
}
