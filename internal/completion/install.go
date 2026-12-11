// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package completion

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

// The block Install writes in a profile, between these lines; the Docker
// Compose directory's amass command writes the same block, so whichever
// runs last replaces it. legacyMarker began the earlier, single-line block.
const (
	blockBegin   = "# >>> amass shell completion >>>"
	blockEnd     = "# <<< amass shell completion <<<"
	legacyMarker = "# amass shell completion"
)

// ShellOf is the shell a SHELL value names ("/bin/zsh" is zsh), or "".
func ShellOf(shellEnv string) string {
	name := strings.TrimSuffix(strings.ToLower(filepath.Base(shellEnv)), ".exe")
	if name == "pwsh" {
		return "powershell"
	}
	if slices.Contains(Shells, name) {
		return name
	}
	return ""
}

// powershellProfiles are the profile files of the PowerShells installed:
// PowerShell 7 (pwsh) and Windows PowerShell, each asked where its profile
// is, since Windows can move the Documents folder (to OneDrive, say).
var powershellProfiles = func() []string {
	var out []string
	for _, exe := range []string{"pwsh", "powershell"} {
		path, err := exec.LookPath(exe)
		if err != nil {
			continue
		}
		b, err := exec.Command(path, "-NoProfile", "-NonInteractive", "-Command",
			"$PROFILE.CurrentUserCurrentHost").Output()
		if p := strings.TrimSpace(string(b)); err == nil && p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// writeBlock puts the completion's lines in a profile file between the
// block's markers, in place of the block there (written by this or by the
// Compose directory's amass command, or the earlier single-line block) or at
// its end. It reports "added", "updated" or "unchanged".
func writeBlock(file string, lines []string) (string, error) {
	b, err := os.ReadFile(file)
	if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	text := string(b)
	block := blockBegin + "\n" + strings.Join(lines, "\n") + "\n" + blockEnd + "\n"
	rows := strings.SplitAfter(text, "\n")
	if len(rows) > 0 && rows[len(rows)-1] == "" {
		rows = rows[:len(rows)-1]
	}
	start, end := -1, -1
	for i, row := range rows {
		r := strings.TrimSpace(row)
		if r == blockBegin && start < 0 {
			start = i
		} else if r == blockEnd && start >= 0 {
			end = i + 1
			break
		} else if r == legacyMarker && start < 0 {
			// the earlier block: the marker and the lines after it that load
			// the completion
			start, end = i, i+1
			for end < len(rows) && (strings.Contains(rows[end], "amass") || strings.Contains(rows[end], "compinit")) {
				end++
			}
			break
		}
	}
	status := "added"
	if start >= 0 && end > start {
		if strings.Join(rows[start:end], "") == block {
			return "unchanged", nil
		}
		rows = append(rows[:start], append([]string{block}, rows[end:]...)...)
		status = "updated"
	} else {
		if text != "" && !strings.HasSuffix(text, "\n") {
			rows = append(rows, "\n")
		}
		if text != "" {
			block = "\n" + block
		}
		rows = append(rows, block)
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return "", err
	}
	return status, os.WriteFile(file, []byte(strings.Join(rows, "")), 0o644)
}

// Install sets a shell up to complete prog, under the home directory home:
// zsh and bash load the completion from a line added to ~/.zshrc or
// ~/.bashrc, fish from the script saved where it looks for completions, and
// PowerShell from a line added to each installed PowerShell's profile.
// It changes nothing when the completion is set up already, and says what it
// did.
func Install(shell, prog, home string) (string, error) {
	switch shell {
	case "fish":
		script, err := Script("fish", prog)
		if err != nil {
			return "", err
		}
		path := filepath.Join(home, ".config", "fish", "completions", prog+".fish")
		if b, err := os.ReadFile(path); err == nil && string(b) == script {
			return "Completion for fish is already set up in " + path + ".", nil
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return "", err
		}
		if err := os.WriteFile(path, []byte(script), 0o644); err != nil {
			return "", err
		}
		return "Saved the fish completion to " + path + "; it works in new fish sessions.", nil
	case "zsh", "bash":
		rc := filepath.Join(home, ".zshrc")
		line := fmt.Sprintf("command -v %s >/dev/null && source <(%s completion zsh)", prog, prog)
		if shell == "zsh" {
			// compdef comes with compinit, which the line loads when the
			// rest of ~/.zshrc has not
			line = "(( $+functions[compdef] )) || { autoload -Uz compinit && compinit }; " + line
		} else {
			rc = filepath.Join(home, ".bashrc")
			// eval, not source <(...), which loads nothing in the bash 3.2
			// macOS ships
			line = fmt.Sprintf("command -v %s >/dev/null && eval \"$(%s completion bash)\"", prog, prog)
		}
		status, err := writeBlock(rc, []string{line})
		if err != nil {
			return "", err
		}
		if status == "unchanged" {
			return "Completion for " + shell + " is already set up in " + rc + ".", nil
		}
		return fmt.Sprintf("%s the %s completion in %s; it works in new %s sessions (or run: source %s).",
			strings.ToUpper(status[:1])+status[1:], shell, rc, shell, rc), nil
	case "powershell":
		profiles := powershellProfiles()
		if len(profiles) == 0 {
			return "", fmt.Errorf("no PowerShell (pwsh or powershell) was found to ask for its profile; add this "+
				"line to your profile ($PROFILE) yourself: %s", powershellLine(prog))
		}
		var msgs []string
		for _, profile := range profiles {
			status, err := writeBlock(profile, []string{powershellLine(prog)})
			if err != nil {
				return "", err
			}
			if status == "unchanged" {
				msgs = append(msgs, "Completion for PowerShell is already set up in "+profile+".")
			} else {
				msgs = append(msgs, strings.ToUpper(status[:1])+status[1:]+" the PowerShell completion in "+profile+".")
			}
		}
		return strings.Join(msgs, " ") + " It works in new PowerShell sessions (or run: . $PROFILE).", nil
	}
	return "", fmt.Errorf("no completion for the %q shell; name one of %s", shell, strings.Join(Shells, ", "))
}

// powershellLine loads the completion in a PowerShell profile, when prog is
// installed.
func powershellLine(prog string) string {
	return fmt.Sprintf("if (Get-Command %s -ErrorAction SilentlyContinue) { %s completion powershell | "+
		"Out-String | Invoke-Expression }", prog, prog)
}
