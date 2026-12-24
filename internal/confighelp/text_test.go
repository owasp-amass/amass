// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0
package confighelp

import (
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/resources"
	"gopkg.in/yaml.v3"
)

const written = `# Acme, first quarter
seed:
  domains: # where it starts
    - acme.example   # the main site
    - example.org

scope:
#  ports:
#    - 443

options:
  engine: "http://engine:4000" # the stack's own
  bruteforce: {enabled: true, wordlists: [./a.txt]}
  ai:
    # chosen by the team
    provider: anthropic

  probe_pace_ms: 500

# the end
`

func edit(t *testing.T, content, value string, path ...string) string {
	t.Helper()
	out, err := ApplyEdits(content, []Edit{{Path: path, Value: []byte(value)}})
	if err != nil {
		t.Fatalf("%v: %v", path, err)
	}
	var doc any
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("%v left a file that cannot be read: %v\n%s", path, err, out)
	}
	return out
}

// A change touches the lines of its setting and nothing else.
func TestEditsKeepTheRestOfTheFile(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		path        []string
		old, new    string
	}{
		{"a value keeps its comment", `"http://10.0.0.1:4000"`, []string{"options", "engine"},
			`  engine: "http://engine:4000" # the stack's own`, `  engine: http://10.0.0.1:4000 # the stack's own`},
		{"a list keeps its items' comments", `["acme.example","example.net"]`, []string{"seed", "domains"},
			"    - example.org\n", "    - example.net\n"},
		{"a new name in a group", `true`, []string{"options", "exposure_checks"},
			"  probe_pace_ms: 500\n", "  probe_pace_ms: 500\n  exposure_checks: true\n"},
		{"in a deeper group", `"claude"`, []string{"options", "ai", "model"},
			"    provider: anthropic\n", "    provider: anthropic\n    model: claude\n"},
		{"in a group with only comments", `["80-90",443]`, []string{"scope", "ports"},
			"scope:\n", "scope:\n  ports:\n    - 80-90\n    - 443\n"},
		{"in brackets", `false`, []string{"options", "bruteforce", "enabled"},
			"  bruteforce: {enabled: true, wordlists: [./a.txt]}\n",
			"  bruteforce: {enabled: false, wordlists: [./a.txt]}\n"},
		{"a group that is not there", `"tor"`, []string{"options", "export", "misp", "url"},
			"  probe_pace_ms: 500\n", "  probe_pace_ms: 500\n  export:\n    misp:\n      url: tor\n"},
		{"at the top", `true`, []string{"active"}, "# the end\n", "# the end\n\nactive: true\n"},
		{"what looks like a number is quoted", `"0123"`, []string{"options", "ai", "provider"},
			"    provider: anthropic\n", "    provider: \"0123\"\n"},
		{"taken out", ``, []string{"options", "probe_pace_ms"}, "  probe_pace_ms: 500\n", ""},
		{"taken out of brackets", `null`, []string{"options", "bruteforce", "wordlists"},
			"  bruteforce: {enabled: true, wordlists: [./a.txt]}\n", "  bruteforce: {enabled: true}\n"},
		{"a group left with a comment stays", ``, []string{"options", "ai", "provider"},
			"    provider: anthropic\n", ""},
		{"a group left empty goes", ``, []string{"seed", "domains"},
			"seed:\n  domains: # where it starts\n    - acme.example   # the main site\n    - example.org\n", ""},
		{"what is not there", ``, []string{"options", "nothing", "here"}, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := strings.Replace(written, tc.old, tc.new, 1)
			if got := edit(t, written, tc.value, tc.path...); got != want {
				t.Errorf("got:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

func TestAListInBracketsKeepsThemAndItsComment(t *testing.T) {
	out, err := ApplyEdits("scope:\n  ports: [80, 443]   # the web only\n",
		[]Edit{{Path: []string{"scope", "ports"}, Value: []byte("[80,443,8443]")}})
	if err != nil || out != "scope:\n  ports: [80, 443, 8443] # the web only\n" {
		t.Errorf("%q, %v", out, err)
	}
}

func TestEditsFromNothing(t *testing.T) {
	out := edit(t, "", `["acme.example"]`, "seed", "domains")
	if out = edit(t, out, `true`, "active"); out != "seed:\n  domains:\n    - acme.example\n\nactive: true\n" {
		t.Errorf("got:\n%s", out)
	}
	if out = edit(t, edit(t, out, ``, "active"), ``, "seed", "domains"); strings.TrimSpace(out) != "" {
		t.Errorf("taking everything out left:\n%s", out)
	}
	if _, err := ApplyEdits("- a\n- b\n", []Edit{{Path: []string{"active"}, Value: []byte("true")}}); err == nil {
		t.Error("a list was edited as settings")
	}
	if _, err := ApplyEdits("options: 5\n", []Edit{{Path: []string{"options", "x"}, Value: []byte("1")}}); err == nil {
		t.Error("a value was made a group")
	}
}

// Every setting of the shipped configuration can be changed and changed
// back, and its comments stay.
func TestEditsOfTheShippedConfiguration(t *testing.T) {
	raw, err := resources.GetResourceFileData("config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cat, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	count := func(s string) int { return strings.Count(s, "#") }
	for _, p := range cat.Paths() {
		if strings.HasPrefix(p, "transformations.") {
			continue
		}
		path := strings.Split(p, ".")
		out := edit(t, string(raw), `"changed"`, path...)
		lines, err := Lines(out)
		if err != nil {
			t.Fatal(err)
		}
		at, ok := lines[strings.Join(path, "\x00")]
		if got := strings.Split(out, "\n"); !ok || !strings.Contains(got[at[0]-1], "changed") {
			t.Errorf("%s is not where Lines says (%v)", p, at)
		}
		if count(out) < count(string(raw)) && !strings.Contains(string(raw), "\n  "+path[len(path)-1]+":") {
			t.Errorf("setting %s lost a comment", p)
		}
	}
}

func TestLinesOfASetting(t *testing.T) {
	lines, err := Lines(written)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string][2]int{"seed": {2, 5}, "seed\x00domains": {3, 5}, "scope": {7, 7},
		"options\x00bruteforce": {13, 13}, "options\x00ai\x00provider": {16, 16}, "options": {11, 18}} {
		if lines[path] != want {
			t.Errorf("%q is at %v, want %v", path, lines[path], want)
		}
	}
}
