// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package docscheck

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// DocsDirsEnv names more directories of markdown to check, separated as a
// PATH is: the documentation repository and the Compose repository are
// checked with it, against this repository's records.
const DocsDirsEnv = "AMASS_DOCS_DIRS"

func load(t *testing.T) Interfaces {
	t.Helper()
	read := func(path string) []byte {
		data, err := os.ReadFile(filepath.FromSlash(path))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	in := Interfaces{Groups: ParseSurface(string(read("../../cmd/amass/testdata/surface.txt"))),
		Retired:       ParseNames(string(read("testdata/retired_tools.txt"))),
		RetiredLenses: ParseNames(string(read("testdata/retired_lenses.txt")))}
	tools, err := ParseTools(read("../ai/mcp/testdata/contract.json"))
	if err != nil {
		t.Fatal(err)
	}
	in.Tools = tools
	return in
}

// The documentation shows only commands and flags amass has, and names
// only MCP tools the server offers: every markdown page of this repository,
// and of the directories AMASS_DOCS_DIRS names, is read for the commands in
// its code and the tools it names.
func TestDocumentationNamesWhatExists(t *testing.T) {
	in := load(t)
	if len(in.Groups["lens"].Commands) == 0 || len(in.Groups["enum"].Flags) == 0 || len(in.Tools) == 0 {
		t.Fatalf("the records were not read: %d subcommands, %d tools", len(in.Groups), len(in.Tools))
	}
	for name := range in.Retired {
		if in.Tools[name] {
			t.Errorf("testdata/retired_tools.txt lists %s, which is a tool", name)
		}
	}

	roots := []string{filepath.Join("..", "..")}
	roots = append(roots, filepath.SplitList(os.Getenv(DocsDirsEnv))...)
	pages := 0
	for _, root := range roots {
		if root == "" {
			continue
		}
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				switch d.Name() {
				case ".git", "node_modules", "vendor", "site", "testdata":
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".md") {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			pages++
			rel, _ := filepath.Rel(root, path)
			for _, p := range Check(filepath.ToSlash(filepath.Join(filepath.Base(absolute(root)), rel)), string(data),
				in) {
				t.Error(p)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("%s: %v", root, err)
		}
	}
	if pages == 0 {
		t.Fatal("no markdown page was read")
	}
}

func absolute(path string) string {
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return path
}

func problems(md string, in Interfaces) []string {
	var out []string
	for _, p := range Check("the page", md, in) {
		out = append(out, p.String())
	}
	return out
}

// What the check finds, and what it leaves alone.
func TestCheck(t *testing.T) {
	in := Interfaces{
		Groups: ParseSurface("amass lens\n    Views\n  commands:\n    family\n        Organizations\n    attack\n" +
			"        Paths\n  flags:\n    -d\n        <string> Domain\n    -read-stats\n        Print the reads\n" +
			"\namass review\n    Review\n  commands:\n    approve\n        Approve\n  flags:\n    -reviewer\n" +
			"        <string> Name\n\namass enum\n    Enumerate\n  flags:\n    -d\n        <value> Domains\n" +
			"    -active\n        Probe\n\namass export\n    Export\n  commands:\n    nmap\n        Nmap XML\n  flags:\n" +
			"    -o\n        <string> File\n"),
		Tools:         map[string]bool{"list_assets": true, "get_asset": true},
		Retired:       map[string]bool{"find_assets": true},
		RetiredLenses: map[string]bool{"attack-paths": true},
	}
	for _, ok := range []string{
		"Run `amass lens family -d example.com -read-stats`.",
		"Run `amass lens -d example.com family` or `amass lens <name>`.",
		"```\namass review approve own-2 -reviewer me | tee out.txt\n```",
		"```\ndocker compose run --rm lens attack -d example.com\n```",
		"```\ndocker compose run --rm export-files nmap -o example.xml\n```",
		"```\namass enum -d example.com \\\n  -active\n```",
		"The `list_assets` tool and the `get_asset` MCP tool; a `data_sources` key; MCP `holder_steps`.",
		"The attack lens, and the `family` lens.",
		"Earlier names:\n\n" + Off + "\n`amass lens attack-paths` was the attack-paths lens.\n" + On +
			"\n\nNow `amass lens attack`.",
		"```\ndocker compose run --rm --entrypoint /bin/amass ai lens nothing\n```",
		"Amass lens and review commands are described below; amass lens nothing.",
		"`amass lens family -h`",
	} {
		if got := problems(ok, in); len(got) != 0 {
			t.Errorf("%q: %v", ok, got)
		}
	}
	for md, want := range map[string]string{
		"Run `amass lens attack-paths -d example.com`.":         "amass lens has no command attack-paths",
		"Run `amass lens family -reviewer me`.":                 "amass lens has no flag -reviewer",
		"```\ndocker compose run --rm review accounts\n```":     "amass review has no command accounts",
		"```\ndocker compose run --rm export-files burp\n```":   "amass export has no command burp",
		"```\namass enum -d example.com \\\n  -aggressive\n```": "amass enum has no flag -aggressive",
		"```\n/bin/amass lens family --proposal=x\n```":         "amass lens has no flag -proposal",
		"Call `find_assets` first.":                             "`find_assets` is no longer an MCP tool",
		"The `list_things` tool lists them.":                    "`list_things` is named as an MCP tool, and is not one",
		"The attack-paths lens plans them.":                     "the attack-paths lens has another name now",
		"The `attack-paths` lens plans them.":                   "the attack-paths lens has another name now",
		"A command over\ntwo lines: `amass lens\nfamily -x`.":   "amass lens has no flag -x",
	} {
		got := problems(md, in)
		if len(got) != 1 || !strings.Contains(got[0], want) {
			t.Errorf("%q: %v, want %s", md, got, want)
		}
	}
	if got := Check("the page", "one\n\ntwo\nthree `amass lens nope`\n", in); len(got) != 1 || got[0].Line != 4 {
		t.Errorf("the line of a problem: %+v", got)
	}
}
