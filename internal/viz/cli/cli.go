// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package cli is the amass viz command, which asks the Amass MCP HTTP server
// (amass-mcp-http) for a link that opens the web interface, at the Dashboard
// or in the graph at a subject. The server keeps the link, and serves the
// interface behind it, for eight hours; the command prints it and exits.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fatih/color"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/owasp-amass/amass/v6/config"
	"github.com/owasp-amass/amass/v6/internal/afmt"
	amassmcp "github.com/owasp-amass/amass/v6/internal/ai/mcp"
	"github.com/owasp-amass/amass/v6/internal/explore"
	amasshttp "github.com/owasp-amass/amass/v6/internal/net/http"
)

// Description is shown in the amass subcommand list.
const Description = "Print a link that opens the web interface, at the Dashboard or at an asset"

// The environment the command reads: where the Amass MCP HTTP server is,
// and its tokens. Tokens are read from the environment or a file, never from
// a flag, so they do not show in the process list or the shell's history.
const (
	ServerEnv        = "AMASS_MCP_URL"
	TokenEnv         = amassmcp.TokenEnv
	OperatorTokenEnv = amassmcp.OperatorTokenEnv
	// DefaultServer is where the server listens when it is told nothing, and
	// where the Compose stack publishes it.
	DefaultServer = "http://" + amassmcp.LocalAddress + "/mcp"
)

var views = []string{amassmcp.ViewFootprint, amassmcp.ViewCorrelation, amassmcp.ViewInfrastructure}

// CLIWorkflow runs amass viz and exits with status 1 on failure.
func CLIWorkflow(cmdName string, args []string) {
	if err := Run(context.Background(), cmdName, args, os.Stdout, color.Error, os.Getenv); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}

		_, _ = afmt.R.Fprintf(color.Error, "%v\n", amasshttp.Scrub(err.Error()))
		os.Exit(1)
	}
}

// Run parses the flags, asks the server's visualize tool for the subject
// and writes the link alone to out, so a script can read it; what the link
// shows goes to errout.
func Run(ctx context.Context, cmdName string, args []string, out, errout io.Writer,
	getenv func(string) string) error {
	fs := flag.NewFlagSet(cmdName, flag.ContinueOnError)
	fs.SetOutput(errout)

	var domain, org, id, view, server, dir string
	var operator bool
	var timeout time.Duration
	fs.StringVar(&domain, "d", "", "Domain the explorer opens at")
	fs.StringVar(&org, "org", "", "Organization's name the explorer opens at")
	fs.StringVar(&id, "id", "", "Asset ID the explorer opens at (as a list of matches gives it)")
	fs.StringVar(&view, "view", "", "View it opens on, for a domain or an organization: "+strings.Join(views, ", ")+
		" (default footprint)")
	fs.StringVar(&server, "server", "", "Amass MCP HTTP server's address (default from "+ServerEnv+", or "+
		DefaultServer+")")
	fs.StringVar(&dir, "dir", "", "Amass data directory the server on this computer was given")
	fs.BoolVar(&operator, "operator", false, "Use the operator token ("+OperatorTokenEnv+"), to start "+
		"enumerations and decide proposals")
	fs.DurationVar(&timeout, "timeout", 3*time.Minute, "Longest to wait for the link")
	fs.Usage = func() {
		_, _ = fmt.Fprintf(errout, "Usage: %s [flags] [subject]\n\n%s.\nWithout a subject it opens at the Dashboard. "+
			"The subject is a domain (-d), an organization (-org), an asset ID (-id) or any text a stored asset "+
			"holds, such as a person's name or a street address. The Amass MCP HTTP server gives the link, which "+
			"works for eight hours.\n\nFlags:\n", cmdName, Description)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}

	subject, err := oneSubject(domain, org, id, strings.Join(fs.Args(), " "))
	if err != nil {
		return err
	}
	if view != "" && !slices.Contains(views, view) {
		return fmt.Errorf("-view is one of %s", strings.Join(views, ", "))
	}
	if timeout <= 0 {
		return errors.New("the timeout must be positive")
	}
	endpoint, err := serverURL(server, getenv(ServerEnv))
	if err != nil {
		return err
	}
	env := TokenEnv
	if operator {
		env = OperatorTokenEnv
	}
	token, source, err := tokenFrom(env, dir, getenv)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ans, err := askLink(ctx, endpoint, token, source, subject, view)
	if err != nil {
		return err
	}
	return report(ans, operator, out, errout)
}

// tokenFrom is the token in the variable env, or else in the file the
// variable env_FILE names, as Compose hands a token kept in a file, or else
// the one a server on this computer keeps in its data directory (dir, or the
// default). It also gives where that is, for a token the server refuses.
func tokenFrom(env, dir string, getenv func(string) string) (token, source string, err error) {
	if token := strings.TrimSpace(getenv(env)); token != "" {
		return token, env, nil
	}
	path := getenv(env + "_FILE")
	if path == "" {
		dir = config.OutputDirectory(dir)
		token, err := amassmcp.KeptToken(dir, env)
		if token == "" && err == nil {
			err = fmt.Errorf("no Amass MCP HTTP server has kept a token in %s: start amass-mcp-http, which gives "+
				"the link, give -dir if it was given one, or set %s (or %s_FILE) for one elsewhere", dir, env, env)
		}
		return token, dir + ": if it was started with -dir, give the same -dir", err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", "", fmt.Errorf("%s_FILE: %w", env, err)
	}
	if token = strings.TrimSpace(string(data)); token == "" {
		return "", "", fmt.Errorf("%s_FILE: %s holds no token; scripts/up writes it when it starts the MCP server",
			env, path)
	}
	return token, path + ", which " + env + "_FILE names", nil
}

// oneSubject is the one subject the flags and the arguments name.
func oneSubject(domain, org, id, text string) (string, error) {
	var named []string
	for _, s := range []string{domain, org, id, text} {
		if s = strings.TrimSpace(s); s != "" {
			named = append(named, s)
		}
	}
	switch len(named) {
	case 0:
		// the web interface opens at the Dashboard
		return "", nil
	case 1:
		return named[0], nil
	}
	return "", errors.New("name one subject: -d, -org, -id or text, not several")
}

// serverURL is the server's MCP endpoint: the flag, else the environment,
// else DefaultServer. An address with no path is given the server's /mcp.
func serverURL(flagValue, envValue string) (string, error) {
	raw := strings.TrimSpace(flagValue)
	if raw == "" {
		raw = strings.TrimSpace(envValue)
	}
	if raw == "" {
		raw = DefaultServer
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("the server's address %q is not an http(s) URL", raw)
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/mcp"
	}
	return u.String(), nil
}

// answer is what the visualize tool returns that the command reports.
type answer struct {
	Link         string              `json:"interactive_url"`
	View         string              `json:"view"`
	Subject      string              `json:"subject"`
	Organization string              `json:"organization"`
	Partial      string              `json:"partial"`
	Candidates   []explore.SearchHit `json:"candidates"`
}

// askLink calls the server's visualize tool for the subject.
func askLink(ctx context.Context, endpoint, token, source, subject, view string) (answer, error) {
	tr := &bearer{token: token, base: http.DefaultTransport}
	client := mcp.NewClient(&mcp.Implementation{Name: "amass-viz", Version: afmt.Version}, nil)
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: endpoint,
		HTTPClient: &http.Client{Transport: tr}, DisableStandaloneSSE: true}, nil)
	if err != nil {
		return answer{}, unreachable(endpoint, source, tr.refused(), err)
	}
	defer func() { _ = cs.Close() }()

	args := map[string]any{}
	if subject != "" {
		args["subject"] = subject
	}
	if view != "" {
		args["view"] = view
	}
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: amassmcp.ToolVisualize, Arguments: args})
	if err != nil {
		return answer{}, unreachable(endpoint, source, tr.refused(), err)
	}
	var text strings.Builder
	for _, c := range res.Content {
		if t, ok := c.(*mcp.TextContent); ok {
			text.WriteString(t.Text)
		}
	}
	if res.IsError {
		return answer{}, errors.New(strings.TrimSpace(text.String()))
	}

	var ans answer
	if err := json.Unmarshal([]byte(text.String()), &ans); err != nil {
		return answer{}, fmt.Errorf("the server's answer was not understood: %w", err)
	}
	return ans, nil
}

// unreachable says why the server gave no answer. source is where the token
// came from (tokenFrom).
func unreachable(endpoint, source string, status int, err error) error {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("the Amass MCP HTTP server at %s refused the token in %s", endpoint, source)
	}
	return fmt.Errorf("could not reach the Amass MCP HTTP server at %s (%v); start it (amass-mcp-http), or give "+
		"its address with -server or %s", endpoint, err, ServerEnv)
}

// report writes the link to out and what it shows to errout; a subject
// that names several assets lists them instead.
func report(ans answer, operator bool, out, errout io.Writer) error {
	if len(ans.Candidates) > 0 {
		_, _ = fmt.Fprintln(errout, "Several assets match:")
		for _, c := range ans.Candidates {
			_, _ = fmt.Fprintf(errout, "  %-10s %-16s %s\n", c.ID, c.Type, c.Label)
		}
		return errors.New("name one of them with -id")
	}
	if ans.Link == "" {
		return errors.New("the server gives no explorer links: set AMASS_MCP_PUBLIC_URL, the address browsers " +
			"reach it at, where it runs")
	}

	_, _ = fmt.Fprintln(out, ans.Link)
	what := ans.Subject
	if what == "" {
		what = ans.Organization
	}
	switch {
	case ans.View == amassmcp.ViewDashboard:
		_, _ = fmt.Fprintln(errout, "Opens the web interface at the Dashboard. The link works for eight hours.")
	case what != "":
		_, _ = fmt.Fprintf(errout, "Opens the explorer at %s (%s view). The link works for eight hours.\n",
			what, ans.View)
	}
	if ans.Partial != "" {
		_, _ = fmt.Fprintf(errout, "The first drawing is cut: %s.\n", strings.TrimSuffix(ans.Partial, "."))
	}
	if operator {
		_, _ = fmt.Fprintln(errout, "Enumerations can be started and proposals decided in it.")
	}
	return nil
}

// bearer adds the token to each request and keeps the last status the
// server refused one with.
type bearer struct {
	token string
	base  http.RoundTripper

	mu     sync.Mutex
	status int
}

func (b *bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	resp, err := b.base.RoundTrip(r)
	if err == nil && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
		b.mu.Lock()
		b.status = resp.StatusCode
		b.mu.Unlock()
	}
	return resp, err
}

func (b *bearer) refused() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.status
}
