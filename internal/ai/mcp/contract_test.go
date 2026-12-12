// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/collect"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/review"
)

// updateContract rewrites testdata/contract.json from the server as it is:
// go test ./internal/ai/mcp -run TestToolContract -update
var updateContract = flag.Bool("update", false, "rewrite testdata/contract.json from the server as it is")

const (
	contractFile   = "testdata/contract.json"
	promptsRequest = `{"jsonrpc":"2.0","id":3,"method":"prompts/list"}`
)

// contract is what a client is told of the server: its tools, each with
// its title, description, input schema and annotations, and its prompts.
type contract struct {
	Tools   []map[string]any `json:"tools"`
	Prompts []map[string]any `json:"prompts"`
}

// serverContract asks a server for its tools and prompts, as a client
// does, and lists them by name.
func serverContract(t *testing.T, server Server) contract {
	t.Helper()
	out := exchange(t, server, initRequest, initializedNote, listRequest, promptsRequest)
	var c contract
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		var reply struct {
			ID     int `json:"id"`
			Result struct {
				Tools      []map[string]any `json:"tools"`
				Prompts    []map[string]any `json:"prompts"`
				NextCursor string           `json:"nextCursor"`
			} `json:"result"`
			Error any `json:"error"`
		}
		if err := json.Unmarshal([]byte(line), &reply); err != nil {
			t.Fatalf("%v: %s", err, line)
		}
		if reply.Error != nil || reply.Result.NextCursor != "" {
			t.Fatalf("the list is an error or is not whole: %s", line)
		}
		switch reply.ID {
		case 2:
			c.Tools = reply.Result.Tools
		case 3:
			c.Prompts = reply.Result.Prompts
		}
	}
	if len(c.Tools) == 0 {
		t.Fatalf("the server listed no tools: %s", out)
	}
	byName := func(list []map[string]any) {
		sort.Slice(list, func(i, j int) bool { return list[i]["name"].(string) < list[j]["name"].(string) })
	}
	byName(c.Tools)
	byName(c.Prompts)
	return c
}

// contractServers are the two servers a client meets: the read-only one,
// and the operator's, which adds the tools that act.
func contractServers(t *testing.T) map[string]Server {
	t.Helper()
	runner := ai.ToolRunner{Limits: graph.DefaultLimits(), Catalog: nodeCatalog{}}
	m := &collect.Manager{Engine: &fakeEngine{}, Config: func() (*config.Config, error) {
		return config.NewConfig(), nil
	}, PollInterval: time.Hour}
	t.Cleanup(m.Close)
	op := &Operator{Collect: m, Journal: &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")},
		Keyed: map[string][]string{"Shodan": {"apikey"}}}
	return map[string]Server{"read_only": {Runner: runner}, "operator": {Runner: runner, Operator: op}}
}

// The tools are a contract: assistants, saved prompts and client
// configurations name them and fill their inputs from their schemas. Every
// tool and prompt of both servers is written in testdata/contract.json, and
// a change to any (a rename, an input dropped or retyped, a description
// reworded) fails here until the file is updated on purpose and the change
// is seen in review.
func TestToolContract(t *testing.T) {
	got := map[string]contract{}
	for name, server := range contractServers(t) {
		got[name] = serverContract(t, server)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(got); err != nil {
		t.Fatal(err)
	}

	if *updateContract {
		if err := os.MkdirAll(filepath.Dir(contractFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(contractFile, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}

	data, err := os.ReadFile(contractFile)
	if err != nil {
		t.Fatalf("%v\nwrite it with: go test ./internal/ai/mcp -run TestToolContract -update", err)
	}
	var want map[string]contract
	if err := json.Unmarshal(data, &want); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"read_only", "operator"} {
		compareContract(t, name, "tool", want[name].Tools, got[name].Tools)
		compareContract(t, name, "prompt", want[name].Prompts, got[name].Prompts)
	}
	if t.Failed() {
		t.Log("If the change is meant, update the documentation and the prompts that name it, then: " +
			"go test ./internal/ai/mcp -run TestToolContract -update")
	}
}

// compareContract names each tool or prompt taken away, added or changed,
// and for a changed one the fields that differ.
func compareContract(t *testing.T, server, kind string, want, got []map[string]any) {
	t.Helper()
	index := func(list []map[string]any) map[string]map[string]any {
		m := map[string]map[string]any{}
		for _, x := range list {
			m[x["name"].(string)] = x
		}
		return m
	}
	w, g := index(want), index(got)
	for name := range w {
		if _, ok := g[name]; !ok {
			t.Errorf("%s: the %s %s is gone", server, kind, name)
		}
	}
	for name, now := range g {
		was, ok := w[name]
		if !ok {
			t.Errorf("%s: the %s %s is new", server, kind, name)
			continue
		}
		fields := map[string]bool{}
		for k := range was {
			fields[k] = true
		}
		for k := range now {
			fields[k] = true
		}
		for k := range fields {
			a, _ := json.Marshal(was[k])
			b, _ := json.Marshal(now[k])
			if !bytes.Equal(a, b) {
				t.Errorf("%s: the %s %s changed its %s:\n  was %s\n  now %s", server, kind, name, k, a, b)
			}
		}
	}
}

var toolName = regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z0-9]+)*$`)

// What every tool keeps to, whatever the file says: a name an assistant
// can type, a description to choose it by, an object for its inputs, and no
// tool listed twice. The operator's server has every tool of the read-only
// one.
func TestToolsAreWellFormed(t *testing.T) {
	servers := contractServers(t)
	names := map[string]map[string]bool{}
	for server, s := range servers {
		names[server] = map[string]bool{}
		for _, tool := range serverContract(t, s).Tools {
			name, _ := tool["name"].(string)
			if !toolName.MatchString(name) {
				t.Errorf("%s: %q is not a tool name (lower case, words joined by _)", server, name)
			}
			if names[server][name] {
				t.Errorf("%s: %s is listed twice", server, name)
			}
			names[server][name] = true
			if desc, _ := tool["description"].(string); strings.TrimSpace(desc) == "" {
				t.Errorf("%s: %s has no description to choose it by", server, name)
			}
			schema, _ := tool["inputSchema"].(map[string]any)
			if schema == nil || schema["type"] != "object" {
				t.Errorf("%s: the inputs of %s are not an object: %v", server, name, tool["inputSchema"])
			}
		}
	}
	if len(names["read_only"]) == 0 {
		t.Fatal("the read-only server lists no tools")
	}
	for name := range names["read_only"] {
		if !names["operator"][name] {
			t.Errorf("the operator's server lacks %s, which the read-only one has", name)
		}
	}
	if len(names["operator"]) <= len(names["read_only"]) {
		t.Error("the operator's server adds no tools")
	}
}
