// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package completion

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const sampleHelp = `Usage of lens:
  -config string
    	Amass configuration file
  -d string
    	Enumerated domain the lens starts from (same as -domain)
  -format string
    	Output format: text or json (signals: text, json or markdown) (default "text")
  -path int
    	attack-paths: show this path (its number in the listing) in full
  -read-stats
    	Print the database reads the run made and their time to standard error
`

func source() Source {
	return Source{
		Subcommands: []Candidate{{Value: "lens", Help: "Read-only views"}, {Value: "enum", Help: "Enumerate"}},
		Commands: func(sub string) []Candidate {
			if sub == "lens" {
				return []Candidate{{Value: "attack-paths", Help: "What an attacker could do"},
					{Value: "family", Help: "Organizations tied to a domain"}}
			}
			return nil
		},
		Flags: func(sub, command string) []Flag { return ParseFlags(sampleHelp) },
	}
}

func values(c []Candidate) string {
	var out []string
	for _, x := range c {
		out = append(out, x.Value)
	}
	return strings.Join(out, " ")
}

// Tab completes the subcommands, their commands, the flags (after the
// command or before it, past a flag's value), a flag's listed values, and
// says when a value is a file.
func TestComplete(t *testing.T) {
	for _, tc := range []struct {
		words []string
		want  string
		files bool
	}{
		{[]string{""}, "enum lens", false},
		{[]string{"le"}, "lens", false},
		{[]string{"-v"}, "-version", false},
		{[]string{"lens", ""}, "attack-paths family", false},
		{[]string{"lens", "att"}, "attack-paths", false},
		{[]string{"lens", "attack-paths", "-f"}, "-format", false},
		{[]string{"lens", "attack-paths", "-r"}, "-read-stats", false},
		{[]string{"lens", "attack-paths", "-format", ""}, "json text", false},
		{[]string{"lens", "attack-paths", "-format=j"}, "-format=json", false},
		{[]string{"lens", "attack-paths", "-config", ""}, "", true},
		{[]string{"lens", "-d", "acme.example", ""}, "attack-paths family", false},
		{[]string{"lens", "attack-paths", "-read-stats", ""}, "", false},
		{[]string{"lens", "attack-paths", "-path", ""}, "", false},
		{[]string{"enum", ""}, "", false},
		{[]string{"lens", EmptyWord}, "attack-paths family", false},
	} {
		got, files := Complete(source(), tc.words)
		if values(got) != tc.want || files != tc.files {
			t.Errorf("%q = %q files %v, want %q files %v", tc.words, values(got), files, tc.want, tc.files)
		}
	}
	// a flag is shown with its type and help
	got, _ := Complete(source(), []string{"lens", "family", "-con"})
	if len(got) != 1 || got[0].Help != "(string) Amass configuration file" {
		t.Errorf("flag help = %+v", got)
	}
}

// The flags are read from the flag package's usage, each with its type and
// the first line of its help.
func TestParseFlags(t *testing.T) {
	flags := ParseFlags(sampleHelp)
	if len(flags) != 5 {
		t.Fatalf("flags = %+v", flags)
	}
	if f := flags[4]; f.Name != "read-stats" || f.Type != "" || !strings.HasPrefix(f.Help, "Print the database") {
		t.Errorf("bool flag = %+v", f)
	}
	if f := flags[3]; f.Name != "path" || f.Type != "int" {
		t.Errorf("int flag = %+v", f)
	}
}

// The candidates are written one a line, the help after a tab, or the file
// directive alone.
func TestWrite(t *testing.T) {
	var b bytes.Buffer
	Write(&b, []Candidate{{Value: "lens", Help: "Read-only\n views"}, {Value: "db"}}, false)
	if b.String() != "lens\tRead-only views\ndb\n" {
		t.Errorf("written = %q", b.String())
	}
	b.Reset()
	Write(&b, nil, true)
	if b.String() != FileDirective+"\n" {
		t.Errorf("files = %q", b.String())
	}
}

// Each shell's script asks the program for its candidates.
func TestScripts(t *testing.T) {
	for _, shell := range Shells {
		s, err := Script(shell, "amass")
		if err != nil || !strings.Contains(s, "amass __complete") || strings.Contains(s, "PROG") {
			t.Errorf("%s script = %v\n%s", shell, err, s)
		}
	}
	ps, _ := Script("powershell", "amass")
	if !strings.Contains(ps, "Register-ArgumentCompleter -Native -CommandName amass") || !strings.Contains(ps, EmptyWord) ||
		!strings.Contains(ps, "-split \"`t\"") {
		t.Errorf("PowerShell script =\n%s", ps)
	}
	if _, err := Script("tcsh", "amass"); err == nil {
		t.Error("an unknown shell was given a script")
	}
}

// The prober reads a command's flags from its -h output once, and the
// cache answers after.
func TestProber(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake program is a shell script")
	}
	dir := t.TempDir()
	exe := filepath.Join(dir, "fake")
	count := filepath.Join(dir, "count")
	script := "#!/bin/sh\necho x >> " + count + "\ncat <<'EOF'\n" + sampleHelp + "EOF\nexit 2\n"
	if err := os.WriteFile(exe, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	p := &Prober{Exe: exe, CacheDir: filepath.Join(dir, "cache")}
	if flags := p.Flags("lens", "family"); len(flags) != 5 {
		t.Fatalf("flags = %+v", flags)
	}
	// a second prober reads the cache, not the program
	q := &Prober{Exe: exe, CacheDir: filepath.Join(dir, "cache")}
	if flags := q.Flags("lens", "family"); len(flags) != 5 {
		t.Fatalf("cached flags = %+v", flags)
	}
	if b, _ := os.ReadFile(count); strings.Count(string(b), "x") != 1 {
		t.Errorf("the program ran %d times", strings.Count(string(b), "x"))
	}
}
