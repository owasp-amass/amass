// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	aicli "github.com/owasp-amass/amass/v5/internal/ai/cli"
	ae "github.com/owasp-amass/amass/v5/internal/amass_engine"
	"github.com/owasp-amass/amass/v5/internal/assoc"
	"github.com/owasp-amass/amass/v5/internal/completion"
	"github.com/owasp-amass/amass/v5/internal/enum"
	lenscli "github.com/owasp-amass/amass/v5/internal/lens/cli"
	secretscli "github.com/owasp-amass/amass/v5/internal/secrets/cli"
	vizcli "github.com/owasp-amass/amass/v5/internal/viz/cli"
	vulncli "github.com/owasp-amass/amass/v5/internal/vuln/cli"
)

// updateSurface rewrites testdata/surface.txt from the commands as they
// are: go test ./cmd/amass -run TestCommandLineSurface -update
var updateSurface = flag.Bool("update", false, "rewrite testdata/surface.txt from the commands as they are")

const surfaceFile = "testdata/surface.txt"

// The command line is a contract: scripts, the shell's completion, the
// Compose wrapper and the documentation name its subcommands, commands and
// flags. Every one of them, with its help, is written in
// testdata/surface.txt, and a change to any (a rename, a flag dropped, a
// help text reworded) fails here until the file is updated on purpose and
// the change is seen in review.
func TestCommandLineSurface(t *testing.T) {
	got := commandLineSurface(t)
	if *updateSurface {
		if err := os.MkdirAll(filepath.Dir(surfaceFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(surfaceFile, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}

	data, err := os.ReadFile(surfaceFile)
	if err != nil {
		t.Fatalf("%v\nwrite it with: go test ./cmd/amass -run TestCommandLineSurface -update", err)
	}
	want := strings.ReplaceAll(string(data), "\r\n", "\n")
	if got == want {
		return
	}
	t.Errorf("the command line changed:\n%s\nIf the change is meant, update the completion, the Compose wrapper "+
		"and the documentation that name it, then: go test ./cmd/amass -run TestCommandLineSurface -update",
		surfaceDiff(want, got))
}

// Every subcommand the program runs is listed with a description, and
// every listed one is run: the usage and the completion read the list.
func TestSubcommandsAreDescribed(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range subcommands {
		if s.Name == "" || strings.TrimSpace(s.Description) == "" {
			t.Errorf("subcommand %q has no description", s.Name)
		}
		if seen[s.Name] {
			t.Errorf("subcommand %q is listed twice", s.Name)
		}
		seen[s.Name] = true
	}
	if !sort.SliceIsSorted(subcommands, func(i, j int) bool { return subcommands[i].Name < subcommands[j].Name }) {
		t.Error("the subcommands are not listed in order")
	}
}

// No two commands of a group, and no two flags of a command, differ only
// in the case of their letters or in - and _: such names are mistyped.
func TestCommandNamesAreDistinct(t *testing.T) {
	fold := func(s string) string { return strings.ToLower(strings.ReplaceAll(s, "_", "-")) }
	for _, group := range []string{"lens", "db", "review", "export", "ai", "secrets"} {
		seen := map[string]string{}
		for _, c := range groupCommands(group) {
			if other, ok := seen[fold(c[0])]; ok {
				t.Errorf("amass %s: %q and %q are too alike", group, other, c[0])
			}
			seen[fold(c[0])] = c[0]
			if c[0] != fold(c[0]) || strings.ContainsAny(c[0], " \t") {
				t.Errorf("amass %s %q: a command is lower case, its words joined by -", group, c[0])
			}
		}
	}
}

// groupCommands lists a subcommand's commands with their help, as the
// completion offers them.
func groupCommands(group string) [][2]string {
	switch group {
	case "lens", "db", "review", "export":
		return lenscli.Commands(group)
	case "ai":
		return aicli.Commands()
	case "secrets":
		return secretscli.Commands()
	case "completion":
		var out [][2]string
		for _, s := range completion.Shells {
			out = append(out, [2]string{s, "Print the completion script for " + s})
		}
		return append(out, [2]string{"install", "Set up completion in your shell's profile"})
	}
	return nil
}

// commandLineSurface writes every subcommand, command and flag with its
// help, in a fixed order. Flag defaults are left out: some are read from
// the machine the test runs on.
func commandLineSurface(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("# The amass command line: every subcommand, command and flag, with its help.\n")
	b.WriteString("# Written by: go test ./cmd/amass -run TestCommandLineSurface -update\n")

	for _, s := range subcommands {
		fmt.Fprintf(&b, "\namass %s\n    %s\n", s.Name, oneLine(s.Description))
		cmds := groupCommands(s.Name)
		sort.Slice(cmds, func(i, j int) bool { return cmds[i][0] < cmds[j][0] })
		if len(cmds) > 0 {
			b.WriteString("  commands:\n")
		}
		for _, c := range cmds {
			fmt.Fprintf(&b, "    %s\n        %s\n", c[0], oneLine(c[1]))
		}
		flags := subcommandFlags(t, s.Name)
		if len(flags) > 0 {
			b.WriteString("  flags:\n")
		}
		for _, f := range flags {
			fmt.Fprintf(&b, "    -%s\n", f[0])
			// a help some commands show alone is followed by their names
			for _, line := range strings.Split(f[1], "\n") {
				if names, ok := strings.CutPrefix(line, forCommands); ok {
					fmt.Fprintf(&b, "            %s\n", names)
					continue
				}
				fmt.Fprintf(&b, "        %s\n", oneLine(line))
			}
		}
	}

	return b.String()
}

// subcommandFlags lists a subcommand's flags, each with its value's name
// and its help.
func subcommandFlags(t *testing.T, sub string) [][2]string {
	t.Helper()
	var help bytes.Buffer
	var err error
	switch sub {
	case "enum":
		args := enum.NewArgs()
		return flagSetFlags(enum.NewFlagset(&args, flag.ContinueOnError))
	case "assoc":
		// its ten triples are flags, as its workflow makes them
		return flagSetFlags(assoc.NewFlagset(&assoc.Args{Triples: make([]string, 10)}, flag.ContinueOnError))
	case "engine":
		return flagSetFlags(ae.NewFlagset(&ae.Args{}, flag.ContinueOnError))
	case "lens", "db", "review", "export":
		return commandFlags(t, sub)
	case "reconcile":
		err = lenscli.RunReconcile(nil, &bytes.Buffer{}, &help, []string{"-h"})
	case "ai":
		err = aicli.Run(nil, &bytes.Buffer{}, &help, []string{"-h"})
	case "secrets":
		err = secretscli.Run(nil, &bytes.Buffer{}, &help, []string{"-h"}, func(string) (string, bool) { return "", false })
	case "viz":
		err = vizcli.Run(context.Background(), "amass viz", []string{"-h"}, &bytes.Buffer{}, &help,
			func(string) string { return "" })
	case "vuln-update":
		err = vulncli.Run("amass vuln-update", []string{"-h"}, &bytes.Buffer{}, &help)
	default:
		return nil
	}
	if err != flag.ErrHelp {
		t.Fatalf("amass %s -h: %v", sub, err)
	}
	flags := helpFlags(help.String())
	if len(flags) == 0 {
		t.Fatalf("amass %s -h lists no flags:\n%s", sub, help.String())
	}
	return flags
}

// forCommands starts the line that names the commands a flag's help is
// for, when not every command of its group shows it.
const forCommands = "for: "

// commandFlags lists the flags the commands of amass lens, db, review or
// export show, each with every help it shows: a command's -h shows only
// the flags it reads, with what each means to it. A help not every
// command shows is followed by a line naming the commands that do.
func commandFlags(t *testing.T, group string) [][2]string {
	t.Helper()
	run := map[string]func(io.Reader, io.Writer, io.Writer, []string) error{"lens": lenscli.RunLens,
		"db": lenscli.RunDB, "review": lenscli.RunReview, "export": lenscli.RunExport}[group]
	cmds := groupCommands(group)
	if len(cmds) == 0 {
		t.Fatalf("amass %s has no commands", group)
	}
	type shown struct {
		help string
		by   []string
	}
	uses := map[string][]*shown{}
	for _, c := range cmds {
		var help bytes.Buffer
		if err := run(nil, &bytes.Buffer{}, &help, []string{c[0], "-h"}); err != flag.ErrHelp {
			t.Fatalf("amass %s %s -h: %v", group, c[0], err)
		}
		flags := helpFlags(help.String())
		if len(flags) == 0 {
			t.Fatalf("amass %s %s -h lists no flags:\n%s", group, c[0], help.String())
		}
		for _, f := range flags {
			found := false
			for _, u := range uses[f[0]] {
				if u.help == f[1] {
					u.by, found = append(u.by, c[0]), true
				}
			}
			if !found {
				uses[f[0]] = append(uses[f[0]], &shown{help: f[1], by: []string{c[0]}})
			}
		}
	}

	var out [][2]string
	for name, list := range uses {
		var lines []string
		for _, u := range list {
			lines = append(lines, u.help)
			if len(u.by) < len(cmds) {
				lines = append(lines, forCommands+strings.Join(u.by, ", "))
			}
		}
		out = append(out, [2]string{name, strings.Join(lines, "\n")})
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0] < out[j][0] })
	return out
}

// flagSetFlags lists a flag set's flags in order.
func flagSetFlags(fs *flag.FlagSet) [][2]string {
	var out [][2]string
	fs.VisitAll(func(f *flag.Flag) {
		kind, usage := flag.UnquoteUsage(f)
		out = append(out, flagLine(f.Name, kind, usage))
	})
	return out
}

func flagLine(name, kind, usage string) [2]string {
	if kind != "" {
		usage = "<" + kind + "> " + usage
	}
	return [2]string{name, usage}
}

// givenDefault is the default the flag package prints after a flag's help.
var givenDefault = regexp.MustCompile(` \(default ("[^"]*"|\S+)\)$`)

// helpFlags reads the flags a -h output lists, as the completion reads
// them, in order and without the defaults the flag package adds.
func helpFlags(help string) [][2]string {
	var out [][2]string
	for _, f := range completion.ParseFlags(help) {
		out = append(out, flagLine(f.Name, f.Type, givenDefault.ReplaceAllString(f.Help, "")))
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0] < out[j][0] })
	return out
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// surfaceDiff shows the lines only one of the two texts has: - for what
// the file has and the commands do not, + for the reverse.
func surfaceDiff(want, got string) string {
	count := func(text string) map[string]int {
		m := map[string]int{}
		for _, l := range strings.Split(text, "\n") {
			m[l]++
		}
		return m
	}
	var b strings.Builder
	only := func(mark, text string, other map[string]int) {
		for _, l := range strings.Split(text, "\n") {
			if other[l] > 0 {
				other[l]--
				continue
			}
			fmt.Fprintf(&b, "%s %s\n", mark, l)
		}
	}
	only("-", want, count(got))
	only("+", got, count(want))
	if b.Len() == 0 {
		return "(the same lines, in another order)"
	}
	return b.String()
}

// The comparison names what was taken away and what was added.
func TestSurfaceDiff(t *testing.T) {
	got := surfaceDiff("a\nb\nc\n", "a\nc\nd\n")
	if got != "- b\n+ d\n" {
		t.Errorf("diff = %q", got)
	}
	if got := surfaceDiff("a\nb", "b\na"); !strings.Contains(got, "another order") {
		t.Errorf("reordered = %q", got)
	}
	if got := givenDefault.ReplaceAllString(`Output format (default "text")`, ""); got != "Output format" {
		t.Errorf("default left in: %q", got)
	}
	if got := givenDefault.ReplaceAllString("Data file (default from the environment)", ""); got !=
		"Data file (default from the environment)" {
		t.Errorf("a default the help states itself was cut: %q", got)
	}
}
