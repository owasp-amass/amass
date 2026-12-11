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

// installMarker marks the line Install adds, so a second run finds it.
const installMarker = "# amass shell completion"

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

// appendOnce adds the completion's line to a profile file, after the
// marker, unless the marker is there already; it reports whether it added
// it.
func appendOnce(file, line string) (bool, error) {
	b, err := os.ReadFile(file)
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	if strings.Contains(string(b), installMarker) {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return false, err
	}
	f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return false, err
	}
	text := "\n" + installMarker + "\n" + line + "\n"
	if len(b) > 0 && !strings.HasSuffix(string(b), "\n") {
		text = "\n" + text
	}
	if _, err := f.WriteString(text); err != nil {
		_ = f.Close()
		return false, err
	}
	return true, f.Close()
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
		added, err := appendOnce(rc, line)
		if err != nil {
			return "", err
		}
		if !added {
			return "Completion for " + shell + " is already set up in " + rc + ".", nil
		}
		return fmt.Sprintf("Added the %s completion to %s; it works in new %s sessions (or run: source %s).", shell,
			rc, shell, rc), nil
	case "powershell":
		profiles := powershellProfiles()
		if len(profiles) == 0 {
			return "", fmt.Errorf("no PowerShell (pwsh or powershell) was found to ask for its profile; add this "+
				"line to your profile ($PROFILE) yourself: %s", powershellLine(prog))
		}
		var msgs []string
		for _, profile := range profiles {
			added, err := appendOnce(profile, powershellLine(prog))
			if err != nil {
				return "", err
			}
			if added {
				msgs = append(msgs, "Added the PowerShell completion to "+profile+".")
			} else {
				msgs = append(msgs, "Completion for PowerShell is already set up in "+profile+".")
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
