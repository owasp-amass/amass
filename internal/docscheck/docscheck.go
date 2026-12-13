// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package docscheck checks documentation against the interfaces it
// describes: every amass command and flag a page shows, and every MCP tool
// it names, must exist. What exists is read from the written records of the
// command line (cmd/amass/testdata/surface.txt) and of the MCP tools
// (internal/ai/mcp/testdata/contract.json), which their own tests keep true.
package docscheck

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// Group is one amass subcommand: its commands, and its flags with whether
// each takes a value.
type Group struct {
	Commands map[string]bool
	Flags    map[string]bool
}

// Interfaces are the commands and tools documentation may name.
type Interfaces struct {
	// Groups are the amass subcommands, by name.
	Groups map[string]*Group
	// Tools are the MCP tools, and Retired the names tools once had.
	Tools   map[string]bool
	Retired map[string]bool
	// RetiredLenses are the names lenses once had as commands.
	RetiredLenses map[string]bool
}

// Problem is something a page says that is not so.
type Problem struct {
	File string
	Line int
	Text string
}

func (p Problem) String() string { return fmt.Sprintf("%s:%d: %s", p.File, p.Line, p.Text) }

// ParseSurface reads the record of the command line the surface test
// writes: each subcommand, its commands and its flags.
func ParseSurface(text string) map[string]*Group {
	groups := map[string]*Group{}
	var cur *Group
	section, last := "", ""
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		switch {
		case strings.HasPrefix(line, "amass ") && !strings.Contains(line, ","):
			cur = &Group{Commands: map[string]bool{}, Flags: map[string]bool{}}
			groups[strings.TrimPrefix(line, "amass ")] = cur
			section = ""
		case line == "  commands:":
			section = "commands"
		case line == "  flags:":
			section = "flags"
		case cur == nil || section == "":
		case strings.HasPrefix(line, "        "):
			// a flag's help starts with the name of its value, if it takes one
			if section == "flags" && last != "" {
				cur.Flags[last] = strings.HasPrefix(strings.TrimSpace(line), "<")
			}
			last = ""
		case strings.HasPrefix(line, "    "):
			name := strings.TrimSpace(line)
			if section == "commands" {
				cur.Commands[name] = true
			} else {
				last = strings.TrimPrefix(name, "-")
				cur.Flags[last] = false
			}
		}
	}
	return groups
}

// ParseTools reads the tool names from the record the MCP contract test
// writes: the tools of every server in it.
func ParseTools(contract []byte) (map[string]bool, error) {
	var servers map[string]struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(contract, &servers); err != nil {
		return nil, err
	}
	tools := map[string]bool{}
	for _, s := range servers {
		for _, t := range s.Tools {
			tools[t.Name] = true
		}
	}
	return tools, nil
}

// ParseNames reads a list of names, one a line; # starts a comment.
func ParseNames(text string) map[string]bool {
	names := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		line, _, _ = strings.Cut(line, "#")
		if line = strings.TrimSpace(line); line != "" {
			names[line] = true
		}
	}
	return names
}

var (
	codeSpan = regexp.MustCompile("`([^`\n]+)`")
	// a tool named as one: "the `x` tool", "the `x` MCP tool", "tool `x`"
	toolNamed = regexp.MustCompile("(?:`([a-z][a-z0-9_]*)`(?:\\s+MCP)?\\s+tool\\b|\\btool\\s+`([a-z][a-z0-9_]*)`)")
	// a lens named as one: "the x lens", "the `x` lens"
	lensNamed = regexp.MustCompile("`?([a-z][a-z0-9-]*)`?\\s+lens\\b")
	word      = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	flagName  = regexp.MustCompile(`^--?([a-z][a-z0-9-]*)(=.*)?$`)
)

// composeServices are the Compose services that run an amass subcommand,
// by the subcommand each runs: docker compose run --rm lens family, and
// docker compose run --rm export-files nmap, which is amass export nmap.
var composeServices = map[string]string{"lens": "lens", "db": "db", "review": "review", "export": "export",
	"export-files": "export"}

// Off and On are the comments between which a page is not checked: where it
// names what no longer exists on purpose, as a list of earlier names does.
const (
	Off = "<!-- docscheck:off -->"
	On  = "<!-- docscheck:on -->"
)

// Check finds what a markdown page says of the command line and the MCP
// tools that is not so. It reads the commands in the page's code: fenced
// blocks, a line at a time, and inline code.
func Check(file, markdown string, in Interfaces) []Problem {
	var out []Problem
	add := func(line int, format string, args ...any) {
		out = append(out, Problem{File: file, Line: line, Text: fmt.Sprintf(format, args...)})
	}

	lines := strings.Split(strings.ReplaceAll(markdown, "\r\n", "\n"), "\n")
	fenced := false
	var prose strings.Builder
	proseAt := 0
	flush := func() {
		text := prose.String()
		prose.Reset()
		if strings.TrimSpace(text) == "" {
			return
		}
		// inline code may run over a line's end; a problem is reported at
		// the line its code starts on
		flat := strings.ReplaceAll(text, "\n", " ")
		lineOf := func(at int) int { return proseAt + strings.Count(text[:at], "\n") }
		for _, m := range codeSpan.FindAllStringSubmatchIndex(flat, -1) {
			span := strings.Join(strings.Fields(flat[m[2]:m[3]]), " ")
			if in.Retired[span] {
				add(lineOf(m[0]), "`%s` is no longer an MCP tool", span)
			}
			for _, p := range checkCommand(span, in.Groups) {
				add(lineOf(m[0]), "`%s`: %s", span, p)
			}
		}
		for _, m := range toolNamed.FindAllStringSubmatchIndex(flat, -1) {
			name := group(flat, m, 1) + group(flat, m, 2)
			if strings.Contains(name, "_") && !in.Tools[name] && !in.Retired[name] {
				add(lineOf(m[0]), "`%s` is named as an MCP tool, and is not one", name)
			}
		}
		for _, m := range lensNamed.FindAllStringSubmatchIndex(flat, -1) {
			if name := group(flat, m, 1); in.RetiredLenses[name] {
				add(lineOf(m[0]), "the %s lens has another name now", name)
			}
		}
	}
	off := false
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		trimmed := strings.TrimSpace(line)
		if trimmed == Off || trimmed == On {
			flush()
			off = trimmed == Off
			continue
		}
		if off {
			continue
		}
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			flush()
			fenced = !fenced
			continue
		}
		if !fenced {
			// a paragraph is read whole
			if trimmed == "" {
				flush()
				continue
			}
			if prose.Len() == 0 {
				proseAt = i + 1
			}
			prose.WriteString(line + "\n")
			continue
		}
		// a command continued over lines with a backslash is one command
		at := i + 1
		cmd := trimmed
		for strings.HasSuffix(cmd, "\\") && i+1 < len(lines) {
			i++
			cmd = strings.TrimSuffix(cmd, "\\") + " " + strings.TrimSpace(lines[i])
		}
		for _, p := range checkCommand(cmd, in.Groups) {
			add(at, "%s", p)
		}
	}
	flush()
	return out
}

// checkCommand finds the amass commands in a line of code and says what is
// wrong with each: a command its subcommand does not have, or a flag it
// does not take.
func checkCommand(code string, groups map[string]*Group) []string {
	var out []string
	toks := tokens(code)
	for i := 0; i < len(toks); i++ {
		group := ""
		switch {
		case (toks[i] == "amass" || strings.HasSuffix(toks[i], "/amass")) && (i == 0 || toks[i-1] != "--entrypoint"):
			if i+1 < len(toks) && groups[toks[i+1]] != nil {
				group = toks[i+1]
				i++
			}
		case toks[i] == "run" && i >= 2 && toks[i-1] == "compose" && toks[i-2] == "docker":
			// docker compose run [--rm] <service> ...
			j := i + 1
			for j < len(toks) && strings.HasPrefix(toks[j], "-") {
				if toks[j] == "--entrypoint" || toks[j] == "-e" || toks[j] == "-v" {
					j++
				}
				j++
			}
			if j < len(toks) && groups[composeServices[toks[j]]] != nil {
				group = composeServices[toks[j]]
				i = j
			}
		}
		if group == "" {
			continue
		}

		g := groups[group]
		command := ""
		for i++; i < len(toks); i++ {
			t := toks[i]
			if shellEnd(t) {
				break
			}
			if m := flagName.FindStringSubmatch(t); m != nil {
				valued, ok := g.Flags[m[1]]
				switch {
				case m[1] == "h" || m[1] == "help":
				case !ok:
					out = append(out, fmt.Sprintf("amass %s has no flag -%s", group, m[1]))
				case valued && m[2] == "":
					i++ // its value
				}
				continue
			}
			if command != "" || len(g.Commands) == 0 {
				continue
			}
			if !word.MatchString(t) {
				// a placeholder, such as <name>, stands for any command
				break
			}
			command = t
			if !g.Commands[t] {
				out = append(out, fmt.Sprintf("amass %s has no command %s", group, t))
			}
		}
		i--
	}
	return out
}

// group is the text of a match's group, "" when the group did not take part.
func group(text string, m []int, n int) string {
	if m[2*n] < 0 {
		return ""
	}
	return text[m[2*n]:m[2*n+1]]
}

// shellEnd reports whether a word ends a command in a shell line.
func shellEnd(t string) bool {
	switch t {
	case "|", "||", "&&", ";", ">", ">>", "<", "2>&1", "&":
		return true
	}
	return strings.HasPrefix(t, "#") || strings.HasPrefix(t, ">") || strings.HasPrefix(t, "2>")
}

// tokens splits a line of code into words, keeping what quotes hold as
// one word.
func tokens(code string) []string {
	var out []string
	var cur strings.Builder
	quote := rune(0)
	inWord := false
	for _, r := range code {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote = r
			inWord = true
		case r == ' ' || r == '\t':
			if inWord {
				out = append(out, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			cur.WriteRune(r)
			inWord = true
		}
	}
	if inWord {
		out = append(out, cur.String())
	}
	return out
}
