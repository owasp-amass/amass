// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"errors"
	"flag"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/owasp-amass/amass/v5/internal/completion"
)

// groupRunners run each group's commands, as amass does.
var groupRunners = map[string]func(args []string, errout *bytes.Buffer) error{
	"lens":   func(a []string, e *bytes.Buffer) error { return RunLens(nil, &bytes.Buffer{}, e, a) },
	"db":     func(a []string, e *bytes.Buffer) error { return RunDB(nil, &bytes.Buffer{}, e, a) },
	"review": func(a []string, e *bytes.Buffer) error { return RunReview(nil, &bytes.Buffer{}, e, a) },
	"export": func(a []string, e *bytes.Buffer) error { return RunExport(nil, &bytes.Buffer{}, e, a) },
}

// commandFlagHelp is the -h of a command, and the flags it lists with
// their help.
func commandFlagHelp(t *testing.T, group, command string) (string, map[string]string) {
	t.Helper()
	var help bytes.Buffer
	if err := groupRunners[group]([]string{command, "-h"}, &help); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("amass %s %s -h: %v", group, command, err)
	}
	flags := map[string]string{}
	for _, f := range completion.ParseFlags(help.String()) {
		flags[f.Name] = f.Help
	}
	return help.String(), flags
}

// A command's -h says what the command does and shows only the flags it
// reads, each with what it means to that command; the others are still
// accepted, as before.
func TestCommandHelpShowsItsOwnFlags(t *testing.T) {
	text, flags := commandFlagHelp(t, "export", "tickets")
	if !strings.Contains(text, "usage: amass export tickets [flags]") || !strings.Contains(text, exportHelp["tickets"]) {
		t.Errorf("export tickets -h does not say what it does:\n%s", text)
	}
	if !strings.HasPrefix(flags["to"], "Where the tickets are kept: ") {
		t.Errorf("export tickets -to: %q", flags["to"])
	}
	for _, other := range []string{"tlp", "include", "scope", "definition", "kind", "inventory", "watch"} {
		if _, ok := flags[other]; ok {
			t.Errorf("export tickets -h shows -%s, which it does not read", other)
		}
	}
	if _, flags := commandFlagHelp(t, "export", "stix"); !strings.Contains(flags["to"], "TAXII") ||
		flags["tlp"] == "" {
		t.Errorf("export stix -h: %v", flags)
	}
	if _, flags := commandFlagHelp(t, "export", "check"); flags["d"] != "" || flags["to"] == "" {
		t.Errorf("export check -h: %v", flags)
	}
	if _, flags := commandFlagHelp(t, "lens", "subdomains"); flags["path"] != "" || flags["since"] != "" ||
		flags["d"] == "" {
		t.Errorf("lens subdomains -h: %v", flags)
	}
	if _, flags := commandFlagHelp(t, "lens", "attack"); flags["path"] == "" {
		t.Errorf("lens attack -h has no -path: %v", flags)
	}
	if _, flags := commandFlagHelp(t, "review", "approve"); flags["as"] == "" || flags["pending"] != "" {
		t.Errorf("review approve -h: %v", flags)
	}
	if _, flags := commandFlagHelp(t, "review", "signals"); !strings.HasPrefix(flags["format"], "Output format: text, json or markdown") {
		t.Errorf("review signals -format: %q", flags["format"])
	}
}

// valueList is a list of the values a flag takes ("elastic, sentinel or
// splunk"), which is not counted in its help's length.
var valueList = regexp.MustCompile(`[a-z0-9+_-]+(, [a-z0-9+_-]+)+( or [a-z0-9+_-]+)?|[a-z0-9+_-]+ or [a-z0-9+_-]+`)

// givenDefault is the default a help ends with, which is not counted
// either.
var givenDefault = regexp.MustCompile(` \(default[^)]*\)$`)

// Every help a command shows is short and says what the flag means, in the
// words the interfaces share, and every command says in a line what it
// gives.
func TestHelpIsShort(t *testing.T) {
	banned := []string{"Amass", "Read-only", "read-only", "of a domain or an organization"}
	check := func(what, help string, limit int) {
		t.Helper()
		prose := valueList.ReplaceAllString(givenDefault.ReplaceAllString(help, ""), "x")
		if n := utf8.RuneCountInString(prose); n > limit {
			t.Errorf("%s: %d characters, past %d: %q", what, n, limit, help)
		}
		for _, b := range banned {
			if strings.Contains(help, b) {
				t.Errorf("%s says %q: %q", what, b, help)
			}
		}
	}
	for group := range groupRunners {
		for _, c := range Commands(group) {
			if _, listed := commandHelp[c[0]]; group == "export" || listed {
				check("amass "+group+" "+c[0], c[1], 85)
			}
			_, flags := commandFlagHelp(t, group, c[0])
			for name, help := range flags {
				check("amass "+group+" "+c[0]+" -"+name, help, 100)
			}
		}
	}
	for _, d := range []string{DBDescription, ExportDescription, ReviewDescription, ReconcileDescription} {
		check("a subcommand", d, 85)
	}
}

// flagHelp names only the commands and flags its groups have, so a renamed
// command or flag cannot leave its help behind.
func TestFlagHelpNamesRealCommandsAndFlags(t *testing.T) {
	for group, byFlag := range flagHelp {
		commands := map[string]bool{}
		shown := map[string]bool{}
		for _, c := range Commands(group) {
			commands[c[0]] = true
			_, flags := commandFlagHelp(t, group, c[0])
			for name := range flags {
				shown[name] = true
			}
		}
		for name, byCommands := range byFlag {
			if !shown[name] {
				t.Errorf("flagHelp %s -%s: no command of the group shows it", group, name)
			}
			for key := range byCommands {
				if key == "*" {
					continue
				}
				for _, c := range strings.Fields(key) {
					if !commands[c] {
						t.Errorf("flagHelp %s -%s names %q, not an amass %s command", group, name, c, group)
					}
				}
			}
		}
	}
}

// amass reconcile shows the flags it reads, with its own -to.
func TestReconcileHelp(t *testing.T) {
	var help bytes.Buffer
	if err := RunReconcile(nil, &bytes.Buffer{}, &help, []string{"-h"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("amass reconcile -h: %v", err)
	}
	flags := map[string]string{}
	for _, f := range completion.ParseFlags(help.String()) {
		flags[f.Name] = f.Help
	}
	if !strings.HasPrefix(flags["to"], "Where the differences go: ") || flags["inventory"] == "" ||
		!strings.Contains(help.String(), ReconcileDescription) {
		t.Errorf("amass reconcile -h:\n%s", help.String())
	}
}
