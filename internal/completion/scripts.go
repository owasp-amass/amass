// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package completion

import (
	"fmt"
	"strings"
)

// Shells are the shells a script is written for.
var Shells = []string{"bash", "zsh", "fish", "powershell"}

// EmptyWord stands for an empty word being completed. Windows PowerShell
// 5.1 leaves empty arguments out when it runs a program, so its script
// passes this in their place.
const EmptyWord = "__amass_empty_word__"

// Script is the completion script of a shell, for the program prog.
func Script(shell, prog string) (string, error) {
	var s string
	switch shell {
	case "bash":
		s = bashScript
	case "zsh":
		s = zshScript
	case "fish":
		s = fishScript
	case "powershell":
		s = powershellScript
	default:
		return "", fmt.Errorf("no completion for the %q shell; use one of %s", shell, strings.Join(Shells, ", "))
	}
	return strings.ReplaceAll(s, "PROG", prog), nil
}

// bashScript completes with the candidates' help shown beside them when
// there are several (bash has no place for help, so it is written into the
// listing and left out once one candidate is left).
const bashScript = `# bash completion for PROG. Load it with:
#   eval "$(PROG completion bash)"
# or add that line to ~/.bashrc. (eval, not source <(...), works in the
# bash 3.2 macOS ships too.)
_PROG_complete() {
    local cur="${COMP_WORDS[COMP_CWORD]}"
    local IFS=$'\n'
    local out
    out=$(PROG __complete "${COMP_WORDS[@]:1:COMP_CWORD}" 2>/dev/null)
    if [[ "$out" == ":file" ]]; then
        COMPREPLY=($(compgen -f -- "$cur"))
        return
    fi
    local -a values helps
    local line
    for line in $out; do
        values+=("${line%%$'\t'*}")
        if [[ "$line" == *$'\t'* ]]; then helps+=("${line#*$'\t'}"); else helps+=(""); fi
    done
    if [[ ${#values[@]} -le 1 ]]; then
        COMPREPLY=("${values[@]}")
        return
    fi
    local i width=0 cols=${COLUMNS:-80}
    for i in "${!values[@]}"; do (( ${#values[i]} > width )) && width=${#values[i]}; done
    COMPREPLY=()
    for i in "${!values[@]}"; do
        if [[ -n "${helps[i]}" ]]; then
            COMPREPLY+=("$(printf "%-${width}s  -- %s" "${values[i]}" "${helps[i]:0:$(( cols - width > 28 ? cols - width - 8 : 20 ))}")")
        else
            COMPREPLY+=("${values[i]}")
        fi
    done
}
complete -o default -F _PROG_complete PROG
`

// zshScript completes with each candidate's help, as zsh shows it.
const zshScript = `#compdef PROG
# zsh completion for PROG. Load it with:
#   source <(PROG completion zsh)
# or add that line to ~/.zshrc (after compinit).
_PROG() {
    local -a lines comps
    local line value help
    lines=("${(@f)$(PROG __complete "${(@)words[2,CURRENT]}" 2>/dev/null)}")
    if [[ "${lines[1]}" == ":file" ]]; then
        _files
        return
    fi
    for line in "${lines[@]}"; do
        [[ -z "$line" ]] && continue
        value="${line%%$'\t'*}"
        value="${value//:/\\:}"
        if [[ "$line" == *$'\t'* ]]; then
            help="${line#*$'\t'}"
            comps+=("${value}:${help}")
        else
            comps+=("${value}")
        fi
    done
    _describe -t commands 'PROG' comps
}
compdef _PROG PROG
`

// fishScript completes with each candidate's help, as fish shows it.
const fishScript = `# fish completion for PROG. Load it with:
#   PROG completion fish | source
# or save it as ~/.config/fish/completions/PROG.fish.
function __PROG_complete
    set -l args (commandline -opc)
    set -e args[1]
    set -l out (PROG __complete $args (commandline -ct) 2>/dev/null)
    if test "$out[1]" = ":file"
        __fish_complete_path (commandline -ct)
        return
    end
    printf '%s\n' $out
end
complete -c PROG -f -a '(__PROG_complete)'
`

// powershellScript completes with each candidate's help, as PowerShell shows
// it (in its list of choices, and as a tooltip).
const powershellScript = `# PowerShell completion for PROG. Load it with:
#   PROG completion powershell | Out-String | Invoke-Expression
# or add that line to your profile ($PROFILE).
Register-ArgumentCompleter -Native -CommandName PROG -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $words = @($commandAst.CommandElements |
        Where-Object { $_.Extent.EndOffset -le $cursorPosition } |
        Select-Object -Skip 1 |
        ForEach-Object { $_.ToString() })
    if ($wordToComplete -eq '') { $words += '` + EmptyWord + `' }
    $out = @(& PROG __complete @words 2>$null)
    if ($out.Count -gt 0 -and $out[0] -eq ':file') {
        Get-ChildItem -Path "$wordToComplete*" -ErrorAction SilentlyContinue | ForEach-Object {
            $name = if ($_.PSIsContainer) { $_.Name + [IO.Path]::DirectorySeparatorChar } else { $_.Name }
            [System.Management.Automation.CompletionResult]::new($name, $name, 'ProviderItem', $_.FullName)
        }
        return
    }
    foreach ($line in $out) {
        if (-not $line) { continue }
        $parts = $line -split "` + "`" + `t", 2
        $value = $parts[0]
        $help = if ($parts.Count -gt 1) { $parts[1] } else { $value }
        $kind = if ($value.StartsWith('-')) { 'ParameterName' } else { 'ParameterValue' }
        [System.Management.Automation.CompletionResult]::new($value, $value, $kind, $help)
    }
}
`
