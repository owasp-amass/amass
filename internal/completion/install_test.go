// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package completion

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Installing adds the completion once for each shell, keeping what the
// profile held, and a second run changes nothing.
func TestInstall(t *testing.T) {
	home := t.TempDir()
	profile := filepath.Join(home, "Documents", "PowerShell", "Microsoft.PowerShell_profile.ps1")
	was := powershellProfiles
	powershellProfiles = func() []string { return []string{profile} }
	defer func() { powershellProfiles = was }()
	if err := os.WriteFile(filepath.Join(home, ".zshrc"), []byte("export EDITOR=vi"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, shell := range Shells {
		if _, err := Install(shell, "amass", home); err != nil {
			t.Fatalf("%s: %v", shell, err)
		}
		msg, err := Install(shell, "amass", home)
		if err != nil || !strings.Contains(msg, "already set up") {
			t.Errorf("%s again: %q %v", shell, msg, err)
		}
	}
	zshrc, _ := os.ReadFile(filepath.Join(home, ".zshrc"))
	if !strings.HasPrefix(string(zshrc), "export EDITOR=vi\n") || strings.Count(string(zshrc), installMarker) != 1 ||
		!strings.Contains(string(zshrc), "amass completion zsh") {
		t.Errorf(".zshrc = %q", zshrc)
	}
	bashrc, _ := os.ReadFile(filepath.Join(home, ".bashrc"))
	if !strings.Contains(string(bashrc), "amass completion bash") {
		t.Errorf(".bashrc = %q", bashrc)
	}
	prog := "amass"
	fish, _ := os.ReadFile(filepath.Join(home, ".config", "fish", "completions", prog+".fish"))
	if !strings.Contains(string(fish), "amass __complete") {
		t.Errorf("fish = %q", fish)
	}
	ps, _ := os.ReadFile(profile)
	if !strings.Contains(string(ps), "amass completion powershell | Out-String | Invoke-Expression") ||
		strings.Count(string(ps), installMarker) != 1 {
		t.Errorf("PowerShell profile = %q", ps)
	}
	powershellProfiles = func() []string { return nil }
	if _, err := Install("powershell", "amass", home); err == nil || !strings.Contains(err.Error(), "Invoke-Expression") {
		t.Errorf("no PowerShell found = %v", err)
	}
	if _, err := Install("tcsh", "amass", home); err == nil {
		t.Error("an unknown shell was set up")
	}
	if ShellOf("/bin/zsh") != "zsh" || ShellOf("/usr/bin/tcsh") != "" || ShellOf("pwsh.exe") != "powershell" {
		t.Error("ShellOf")
	}
}
