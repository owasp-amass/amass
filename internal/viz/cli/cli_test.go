// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/owasp-amass/amass/v6/config"
	amassmcp "github.com/owasp-amass/amass/v6/internal/ai/mcp"
)

const (
	readToken     = "read-token-for-the-viz-command-test"
	operatorToken = "operator-token-for-the-viz-command-test"
)

// fakeServer serves a visualize tool as the Amass MCP HTTP server does,
// behind its tokens, and keeps the arguments and token of each call.
type fakeServer struct {
	mu     sync.Mutex
	args   []map[string]any
	tokens []string
	answer func(args map[string]any) *mcp.CallToolResult
}

func (f *fakeServer) start(t *testing.T) string {
	t.Helper()
	server := mcp.NewServer(&mcp.Implementation{Name: "amass-ai", Version: "test"}, nil)
	server.AddTool(&mcp.Tool{Name: amassmcp.ToolVisualize, InputSchema: map[string]any{"type": "object"}},
		func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var args map[string]any
			_ = json.Unmarshal(req.Params.Arguments, &args)
			f.mu.Lock()
			f.args = append(f.args, args)
			f.mu.Unlock()
			return f.answer(args), nil
		})
	sdk := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{JSONResponse: true})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if token != readToken && token != operatorToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		f.tokens = append(f.tokens, token)
		f.mu.Unlock()
		sdk.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func toolText(v any) *mcp.CallToolResult {
	data, _ := json.Marshal(v)
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(data)}}}
}

func env(vars map[string]string) func(string) string {
	return func(k string) string { return vars[k] }
}

func run(t *testing.T, getenv func(string) string, args ...string) (string, string, error) {
	t.Helper()
	var out, errout bytes.Buffer
	err := Run(context.Background(), "amass viz", args, &out, &errout, getenv)
	return out.String(), errout.String(), err
}

func TestVizPrintsTheLink(t *testing.T) {
	f := &fakeServer{answer: func(map[string]any) *mcp.CallToolResult {
		return toolText(map[string]any{"view": "footprint", "subject": "owasp.org",
			"interactive_url": "http://127.0.0.1:18090/viz/abc#focus=1&fill=footprint"})
	}}
	base := f.start(t)

	// an address with no path reaches the server's /mcp
	out, errout, err := run(t, env(map[string]string{TokenEnv: readToken, ServerEnv: base}), "-d", "owasp.org")
	if err != nil {
		t.Fatal(err)
	}
	if out != "http://127.0.0.1:18090/viz/abc#focus=1&fill=footprint\n" {
		t.Errorf("out %q: the link alone, on its own line", out)
	}
	if !strings.Contains(errout, "Opens the explorer at owasp.org (footprint view)") {
		t.Errorf("errout %q does not say what the link shows", errout)
	}
	if len(f.args) != 1 || f.args[0]["subject"] != "owasp.org" || f.args[0]["view"] != nil {
		t.Errorf("visualize was called with %v", f.args)
	}

	// text and a view; the operator token with -operator; -server wins
	_, errout, err = run(t, env(map[string]string{OperatorTokenEnv: operatorToken, ServerEnv: "http://192.0.2.1:1"}),
		"-operator", "-view", "infrastructure", "-server", base+"/mcp", "utica", "university")
	if err != nil {
		t.Fatal(err)
	}
	if got := f.args[1]; got["subject"] != "utica university" || got["view"] != "infrastructure" {
		t.Errorf("visualize was called with %v", got)
	}
	if f.tokens[len(f.tokens)-1] != operatorToken || !strings.Contains(errout, "Enumerations can be started") {
		t.Errorf("-operator did not use the operator token (%q)", errout)
	}
}

// With no subject the link opens the web interface at the Dashboard.
func TestVizOpensTheDashboard(t *testing.T) {
	f := &fakeServer{answer: func(map[string]any) *mcp.CallToolResult {
		return toolText(map[string]any{"view": "dashboard", "interactive_url": "http://127.0.0.1:18090/viz/abc"})
	}}
	out, errout, err := run(t, env(map[string]string{TokenEnv: readToken, ServerEnv: f.start(t)}))
	if err != nil || out != "http://127.0.0.1:18090/viz/abc\n" || !strings.Contains(errout, "at the Dashboard") {
		t.Errorf("out %q, errout %q, %v", out, errout, err)
	}
	if _, named := f.args[0]["subject"]; named {
		t.Errorf("visualize was called with %v", f.args[0])
	}
}

func TestVizListsMatches(t *testing.T) {
	f := &fakeServer{answer: func(map[string]any) *mcp.CallToolResult {
		return toolText(map[string]any{"candidates": []map[string]any{
			{"id": "12", "type": "Organization", "label": "Acme"},
			{"id": "34", "type": "Person", "label": "Acme"}}})
	}}
	base := f.start(t)

	out, errout, err := run(t, env(map[string]string{TokenEnv: readToken, ServerEnv: base}), "acme")
	if err == nil || !strings.Contains(err.Error(), "-id") || out != "" {
		t.Fatalf("several matches: out %q, err %v", out, err)
	}
	for _, want := range []string{"Several assets match", "12", "Organization", "34", "Person"} {
		if !strings.Contains(errout, want) {
			t.Errorf("the matches do not show %q:\n%s", want, errout)
		}
	}
}

func TestVizFailures(t *testing.T) {
	emptyAmassDirectory(t)
	f := &fakeServer{answer: func(args map[string]any) *mcp.CallToolResult {
		if args["subject"] == "nothing.example" {
			return &mcp.CallToolResult{IsError: true,
				Content: []mcp.Content{&mcp.TextContent{Text: "no asset matches nothing.example"}}}
		}
		// a server with no public address draws without a link
		return toolText(map[string]any{"view": "footprint", "subject": "acme.example"})
	}}
	base := f.start(t)
	good := env(map[string]string{TokenEnv: readToken, ServerEnv: base})

	for _, tc := range []struct {
		name   string
		getenv func(string) string
		args   []string
		want   string
	}{
		{"two subjects", good, []string{"-d", "acme.example", "-org", "Acme"}, "name one subject"},
		{"bad view", good, []string{"-view", "3d", "acme.example"}, "-view is one of"},
		{"no token", env(map[string]string{ServerEnv: base}), []string{"acme.example"}, "set " + TokenEnv},
		{"no operator token", good, []string{"-operator", "acme.example"}, "set " + OperatorTokenEnv},
		{"wrong token", env(map[string]string{TokenEnv: "wrong", ServerEnv: base}), []string{"acme.example"},
			"refused the token in " + TokenEnv},
		{"no server", env(map[string]string{TokenEnv: readToken, ServerEnv: "http://127.0.0.1:1"}),
			[]string{"acme.example"}, "could not reach the Amass MCP HTTP server"},
		{"bad address", env(map[string]string{TokenEnv: readToken, ServerEnv: "ftp://acme.example"}),
			[]string{"acme.example"}, "is not an http(s) URL"},
		{"tool error", good, []string{"nothing.example"}, "no asset matches nothing.example"},
		{"no links", good, []string{"acme.example"}, "AMASS_MCP_PUBLIC_URL"},
	} {
		out, _, err := run(t, tc.getenv, tc.args...)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err %v, want %q", tc.name, err, tc.want)
		}
		if out != "" {
			t.Errorf("%s: wrote %q to out", tc.name, out)
		}
	}

	if _, _, err := run(t, good, "-h"); !errors.Is(err, flag.ErrHelp) {
		t.Errorf("-h: %v", err)
	}
}

// A token kept in a file, as Compose hands it, is read from the file the
// variable's _FILE names.
func TestVizReadsTheTokenFromAFile(t *testing.T) {
	f := &fakeServer{answer: func(map[string]any) *mcp.CallToolResult {
		return toolText(map[string]any{"view": "footprint", "subject": "acme.example",
			"interactive_url": "http://127.0.0.1:18090/viz/abc"})
	}}
	base := f.start(t)
	dir := t.TempDir()
	file := filepath.Join(dir, ".mcp-token")
	if err := os.WriteFile(file, []byte(readToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	out, _, err := run(t, env(map[string]string{TokenEnv + "_FILE": file, ServerEnv: base}), "acme.example")
	if err != nil || out != "http://127.0.0.1:18090/viz/abc\n" {
		t.Fatalf("out %q, err %v", out, err)
	}
	for name, path := range map[string]string{"missing": filepath.Join(dir, "missing"), "empty": empty} {
		if _, _, err := run(t, env(map[string]string{TokenEnv + "_FILE": path, ServerEnv: base}),
			"acme.example"); err == nil || !strings.Contains(err.Error(), TokenEnv+"_FILE") {
			t.Errorf("a %s token file: %v", name, err)
		}
	}
}

// A server started with -dir refuses the token of another directory: the
// command says which directory that is, and to give the server's.
func TestVizNamesTheDirectoryOfARefusedToken(t *testing.T) {
	dir := emptyAmassDirectory(t)
	if _, err := amassmcp.KeepToken(dir, TokenEnv); err != nil {
		t.Fatal(err)
	}
	base := (&fakeServer{}).start(t)
	_, _, err := run(t, env(map[string]string{ServerEnv: base}), "acme.example")
	if err == nil || !strings.Contains(err.Error(), "refused the token in "+dir) ||
		!strings.Contains(err.Error(), "give the same -dir") {
		t.Errorf("err = %v", err)
	}
}

// emptyAmassDirectory gives the test an Amass directory of its own, with
// nothing in it, and returns it.
func emptyAmassDirectory(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	for _, env := range []string{"HOME", "XDG_CONFIG_HOME", "AppData"} {
		t.Setenv(env, home)
	}
	dir := config.OutputDirectory()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// Without a token in the environment the command uses the one a server on
// this computer keeps in the Amass directory, and the environment's first.
func TestTokenKeptByTheServer(t *testing.T) {
	kept, err := amassmcp.KeepToken(emptyAmassDirectory(t), OperatorTokenEnv)
	if err != nil {
		t.Fatal(err)
	}
	for given, want := range map[string]string{"": kept, "from-the-environment": "from-the-environment"} {
		token, _, err := tokenFrom(OperatorTokenEnv, "", func(env string) string {
			if env == OperatorTokenEnv {
				return given
			}
			return ""
		})
		if err != nil || token != want {
			t.Errorf("given %q: another token, %v", given, err)
		}
	}
}

// A server given a data directory keeps its token there, and the command
// given the same one finds it.
func TestTokenKeptInTheDirectoryGiven(t *testing.T) {
	emptyAmassDirectory(t)
	dir := t.TempDir()
	kept, err := amassmcp.KeepToken(dir, TokenEnv)
	if err != nil {
		t.Fatal(err)
	}
	none := func(string) string { return "" }
	if token, _, err := tokenFrom(TokenEnv, dir, none); err != nil || token != kept {
		t.Errorf("another token, %v", err)
	}
	if _, _, err := tokenFrom(TokenEnv, "", none); err == nil || !strings.Contains(err.Error(), config.OutputDirectory()) {
		t.Errorf("without it: %v", err)
	}
}
