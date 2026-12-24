// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

// runGroup runs one command of a group: amass <group> <name> [flags].
func runGroup(group string, ops map[string]string, in io.Reader, out, errout io.Writer, args []string) error {
	names := make([]string, 0, len(ops))
	for n := range ops {
		names = append(names, n)
	}

	sort.Strings(names)

	usage := fmt.Sprintf("usage: amass %s <%s> [flags]", group, strings.Join(names, "|"))

	// The name is the first argument that is not a flag or a flag's value,
	// so flags may also come first (amass lens -config c.yaml family).
	at := -1
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			at = i
			break
		}
		if !strings.Contains(a, "=") && !boolFlags[strings.TrimLeft(a, "-")] {
			i++
		}
	}
	if at < 0 {
		return errors.New(usage)
	}

	op, ok := ops[args[at]]
	if !ok {
		return fmt.Errorf("unknown %s %q; %s", group, args[at], usage)
	}

	rest := append(append([]string{}, args[:at]...), args[at+1:]...)
	// the word that follows some review commands: the ID of the proposal to
	// approve, reject or retract, or of the lead to show, and the kind of
	// signals to document
	word := ""
	if group == "review" && takesWord[op] {
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			if !strings.HasPrefix(a, "-") {
				word = a
				rest = append(rest[:i:i], rest[i+1:]...)
				break
			}
			if !strings.Contains(a, "=") && !boolFlags[strings.TrimLeft(a, "-")] {
				i++
			}
		}
	}
	return run(group, in, out, errout, append(rest, op), word)
}

// boolFlags are the flags that take no value.
var boolFlags = map[string]bool{"h": true, "help": true, "read-stats": true, "only": true, "pending": true, "fixed-hubs": true,
	"apply": true, "held-only": true, "proposals": true, "definition": true, "watch": true}

// takesWord are the review operations a word follows.
var takesWord = map[string]bool{"approve": true, "reject": true, "retract": true, "lead": true, "signals": true}

// signalKinds are the kinds of signals amass review signals documents.
const signalKinds = "ownership, duplicates, domains or nets"
