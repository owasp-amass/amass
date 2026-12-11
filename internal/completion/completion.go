// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package completion completes amass command lines in the shell: the
// subcommands, their commands (amass lens attack-paths) and their flags,
// each with its help, so pressing Tab shows what can come next and what it
// does. amass completion <shell> prints the script a shell loads once; the
// script asks amass __complete for the candidates. The flags are read from
// each command's own -h output the first time and cached for that build of
// amass, so new flags appear without a list to keep up.
package completion

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Candidate is one completion and its help.
type Candidate struct {
	Value string `json:"value"`
	Help  string `json:"help,omitempty"`
}

// Flag is a flag a command takes. Type is its value's type, empty for a
// flag that takes none.
type Flag struct {
	Name string `json:"name"`
	Type string `json:"type,omitempty"`
	Help string `json:"help,omitempty"`
}

// Source is what can be completed: the subcommands, the commands each
// takes (none for a subcommand that takes only flags), and the flags of a
// subcommand or of one of its commands.
type Source struct {
	Subcommands []Candidate
	Commands    func(sub string) []Candidate
	Flags       func(sub, command string) []Flag
}

// FileDirective is printed alone when the word being completed is a file
// name, for the shell to complete itself.
const FileDirective = ":file"

// Complete gives the candidates for the last of words (the word being
// completed, possibly empty), and whether it is a file name instead.
func Complete(src Source, words []string) ([]Candidate, bool) {
	if len(words) == 0 {
		words = []string{""}
	}
	cur := words[len(words)-1]
	if cur == EmptyWord {
		cur = ""
	}
	before := words[:len(words)-1]

	if len(before) == 0 {
		if strings.HasPrefix(cur, "-") {
			return filter([]Candidate{{Value: "-h", Help: "Show the program usage message"},
				{Value: "-version", Help: "Print the Amass version number"}}, cur), false
		}
		return filter(src.Subcommands, cur), false
	}

	sub := before[0]
	var commands []Candidate
	if src.Commands != nil {
		commands = src.Commands(sub)
	}
	// the command is the first word after the subcommand that is not a
	// flag or a flag's value
	command := ""
	var flags []Flag
	if src.Flags != nil {
		flags = src.Flags(sub, "")
	}
	for i := 1; i < len(before); i++ {
		w := before[i]
		if strings.HasPrefix(w, "-") {
			if f, ok := findFlag(flags, w); ok && f.Type != "" && !strings.Contains(w, "=") {
				i++ // its value
			}
			continue
		}
		if command == "" && hasValue(commands, w) {
			command = w
			if src.Flags != nil {
				if fl := src.Flags(sub, command); len(fl) > 0 {
					flags = fl
				}
			}
		}
	}

	// a flag's value
	if prev := before[len(before)-1]; strings.HasPrefix(prev, "-") && !strings.Contains(prev, "=") {
		if f, ok := findFlag(flags, prev); ok && f.Type != "" {
			return valuesOf(f, cur)
		}
	}
	if strings.HasPrefix(cur, "-") {
		if name, value, ok := strings.Cut(strings.TrimLeft(cur, "-"), "="); ok {
			if f, found := findFlag(flags, "-"+name); found && f.Type != "" {
				vals, files := valuesOf(f, value)
				for i := range vals {
					vals[i].Value = "-" + name + "=" + vals[i].Value
				}
				return vals, files
			}
		}
		var out []Candidate
		for _, f := range flags {
			help := f.Help
			if f.Type != "" {
				help = strings.TrimSpace("(" + f.Type + ") " + help)
			}
			out = append(out, Candidate{Value: "-" + f.Name, Help: help})
		}
		return filter(out, cur), false
	}
	if command == "" && len(commands) > 0 {
		return filter(commands, cur), false
	}
	return nil, false
}

func hasValue(list []Candidate, v string) bool {
	for _, c := range list {
		if c.Value == v {
			return true
		}
	}
	return false
}

func findFlag(flags []Flag, word string) (Flag, bool) {
	name := strings.TrimLeft(word, "-")
	name, _, _ = strings.Cut(name, "=")
	for _, f := range flags {
		if f.Name == name {
			return f, true
		}
	}
	return Flag{}, false
}

// fileFlag says from its help that a flag's value is a file or a
// directory, and fileFlags name the flags whose value is one.
var fileFlag = regexp.MustCompile(`(?i)\b(file|directory|folder)\b`)

var fileFlags = map[string]bool{"config": true, "dir": true, "journal": true, "output": true, "o": true,
	"log-dir": true, "vuln-data": true, "cf": true, "df": true, "nf": true, "if": true, "ef": true}

// choices reads the values a flag's help lists: "Output format: text or
// json", "one of a, b or c".
var choices = regexp.MustCompile(`(?i)(?:format|one of|is one of|use)\s*:?\s*([a-z0-9_-]+(?:\s*(?:,|or)\s*[a-z0-9_-]+)+)`)

// valuesOf gives the values a flag can take, or that its value is a file.
func valuesOf(f Flag, cur string) ([]Candidate, bool) {
	if m := choices.FindStringSubmatch(f.Help); m != nil {
		var out []Candidate
		for _, v := range regexp.MustCompile(`\s*(?:,|\bor\b)\s*`).Split(m[1], -1) {
			if v = strings.TrimSpace(v); v != "" {
				out = append(out, Candidate{Value: v})
			}
		}
		return filter(out, cur), false
	}
	if fileFlags[f.Name] || fileFlag.MatchString(f.Help) {
		return nil, true
	}
	return nil, false
}

// filter keeps the candidates that begin with prefix, sorted.
func filter(list []Candidate, prefix string) []Candidate {
	var out []Candidate
	for _, c := range list {
		if strings.HasPrefix(c.Value, prefix) {
			out = append(out, c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Value < out[j].Value })
	return out
}

// Write prints the candidates one per line, value and help apart by a tab,
// or the file directive.
func Write(w io.Writer, cands []Candidate, files bool) {
	if files {
		_, _ = fmt.Fprintln(w, FileDirective)
		return
	}
	for _, c := range cands {
		help := strings.Join(strings.Fields(c.Help), " ")
		if help == "" {
			_, _ = fmt.Fprintln(w, c.Value)
			continue
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\n", c.Value, help)
	}
}

// flagLine is a flag in the flag package's usage: "  -name type".
var flagLine = regexp.MustCompile(`^\s+-{1,2}([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\s+([a-z0-9_.]+))?\s*$`)

// ParseFlags reads the flags from a command's -h output, as the flag
// package prints them: each flag, its type, and the first line of its help
// below it.
func ParseFlags(help string) []Flag {
	var out []Flag
	seen := map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(help))
	var last *Flag
	for sc.Scan() {
		line := sc.Text()
		if m := flagLine.FindStringSubmatch(line); m != nil && !strings.Contains(line, "\t") {
			if seen[m[1]] {
				last = nil
				continue
			}
			seen[m[1]] = true
			out = append(out, Flag{Name: m[1], Type: m[2]})
			last = &out[len(out)-1]
			continue
		}
		// the flag package indents help with a tab; a short flag's help can
		// follow it on the same line ("  -v\tverbose")
		if last != nil && strings.HasPrefix(strings.TrimLeft(line, " "), "\t") && last.Help == "" {
			last.Help = strings.TrimSpace(line)
		}
	}
	return out
}

// Prober reads a command's flags from its -h output, through a cache kept
// for one build of amass.
type Prober struct {
	// Exe is the amass binary; CacheDir where the flags are cached ("" for
	// no cache).
	Exe      string
	CacheDir string
	mu       sync.Mutex
	cache    map[string][]Flag
	loaded   bool
}

// Flags gives the flags of a subcommand, or of one of its commands.
func (p *Prober) Flags(sub, command string) []Flag {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := strings.TrimSpace(sub + " " + command)
	if !p.loaded {
		p.loaded = true
		p.cache = map[string][]Flag{}
		if b, err := os.ReadFile(p.cachePath()); err == nil {
			_ = json.Unmarshal(b, &p.cache)
		}
	}
	if flags, ok := p.cache[key]; ok {
		return flags
	}
	args := []string{sub}
	if command != "" {
		args = append(args, command)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, p.Exe, append(args, "-h")...)
	cmd.Env = append(os.Environ(), "NO_COLOR=1")
	// -h prints the usage and exits; its status is not success
	out, _ := cmd.CombinedOutput()
	flags := ParseFlags(string(out))
	p.cache[key] = flags
	if path := p.cachePath(); path != "" {
		if b, err := json.Marshal(p.cache); err == nil {
			_ = os.MkdirAll(filepath.Dir(path), 0o755)
			_ = os.WriteFile(path, b, 0o644)
		}
	}
	return flags
}

// cachePath names the cache for this build of amass: its path, size and
// time, so a new build reads its flags afresh.
func (p *Prober) cachePath() string {
	if p.CacheDir == "" {
		return ""
	}
	st, err := os.Stat(p.Exe)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%d", p.Exe, st.Size(), st.ModTime().UnixNano())))
	return filepath.Join(p.CacheDir, "completion-"+hex.EncodeToString(sum[:8])+".json")
}
