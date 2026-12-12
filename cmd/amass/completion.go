// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	aicli "github.com/owasp-amass/amass/v5/internal/ai/cli"
	"github.com/owasp-amass/amass/v5/internal/completion"
	lenscli "github.com/owasp-amass/amass/v5/internal/lens/cli"
	secretscli "github.com/owasp-amass/amass/v5/internal/secrets/cli"
)

// completionDescription describes amass completion.
const completionDescription = "Print a script that completes amass commands and flags with Tab, with their " +
	"help: amass completion install, or amass completion bash|zsh|fish|powershell"

// completionSource is what the shell completes: the subcommands, the
// commands of lens, db, review, ai, secrets and completion, and each one's
// flags, read from its -h output and cached for this build.
func completionSource() completion.Source {
	exe, err := os.Executable()
	if err != nil {
		exe = os.Args[0]
	}
	cacheDir := ""
	if d, err := os.UserCacheDir(); err == nil {
		cacheDir = filepath.Join(d, "amass")
	}
	prober := &completion.Prober{Exe: exe, CacheDir: cacheDir}

	var subs []completion.Candidate
	for _, s := range subcommands {
		subs = append(subs, completion.Candidate{Value: s.Name, Help: s.Description})
	}
	commands := func(sub string) [][2]string {
		switch sub {
		case "lens", "db", "review", "export":
			return lenscli.Commands(sub)
		case "secrets":
			return secretscli.Commands()
		case "ai":
			return aicli.Commands()
		case "completion":
			var out [][2]string
			for _, s := range completion.Shells {
				out = append(out, [2]string{s, "Print the completion script for " + s})
			}
			return append(out, [2]string{"install", "Set up completion in your shell's profile"})
		}
		return nil
	}
	known := map[string]bool{}
	for _, s := range subcommands {
		known[s.Name] = true
	}

	return completion.Source{
		Subcommands: subs,
		Commands: func(sub string) []completion.Candidate {
			var out []completion.Candidate
			for _, c := range commands(sub) {
				out = append(out, completion.Candidate{Value: c[0], Help: c[1]})
			}
			return out
		},
		Flags: func(sub, command string) []completion.Flag {
			if !known[sub] || sub == "completion" {
				return nil
			}
			// lens, db and review share one set of flags, which a command
			// shows (the group alone shows its usage)
			if command == "" && (sub == "lens" || sub == "db" || sub == "review" || sub == "export") {
				if list := commands(sub); len(list) > 0 {
					command = list[0][0]
				}
			}
			return prober.Flags(sub, command)
		},
	}
}

// runCompletion runs amass completion <shell> and amass __complete, which
// the scripts call. It reports true when it ran one of them.
func runCompletion(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "__complete":
		cands, files := completion.Complete(completionSource(), args[1:])
		completion.Write(os.Stdout, cands, files)
		return true
	case "completion":
		if len(args) >= 2 && args[1] == "install" {
			installCompletion(args[2:])
			return true
		}
		if len(args) != 2 {
			fmt.Fprintf(os.Stderr, "usage: %s completion <bash|zsh|fish|powershell|install>\n\n%s\n", path.Base(os.Args[0]),
				completionHelp)
			os.Exit(1)
		}
		script, err := completion.Script(args[1], progName())
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Print(script)
		return true
	}
	return false
}

// installCompletion runs amass completion install [shell]: the shell named,
// or the one SHELL names.
func installCompletion(args []string) {
	shell := ""
	if len(args) > 0 {
		shell = args[0]
	} else {
		shell = completion.ShellOf(os.Getenv("SHELL"))
		// Windows names no SHELL; its shell is PowerShell
		if shell == "" && runtime.GOOS == "windows" {
			shell = "powershell"
		}
	}
	if shell == "" {
		fmt.Fprintf(os.Stderr, "name the shell: %s completion install <bash|zsh|fish|powershell>\n",
			path.Base(os.Args[0]))
		os.Exit(1)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	msg, err := completion.Install(shell, progName(), home)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(msg)
}

// progName is the program's name as it is typed: amass, not amass.exe or a
// path.
func progName() string {
	return strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe")
}

// completionHelp says how to load a script.
const completionHelp = `Set up your shell once, then press Tab to complete subcommands, commands and flags, each
shown with its help:

  amass completion install            (for the shell $SHELL names, PowerShell on Windows; or name
                                       bash, zsh, fish or powershell)

Or load it yourself:

  bash:  eval "$(amass completion bash)"        (add the line to ~/.bashrc)
  zsh:   source <(amass completion zsh)         (add the line to ~/.zshrc, after compinit)
  fish:  amass completion fish | source         (or save it as ~/.config/fish/completions/amass.fish)
  PowerShell:  amass completion powershell | Out-String | Invoke-Expression   (add the line to $PROFILE)`
