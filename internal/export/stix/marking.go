// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package stix

import (
	"fmt"
	"strings"
)

// The Traffic Light Protocol marks a bundle can carry, as -tlp names
// them. DefaultTLP is the one it carries when none is named: what Amass
// holds says where an organization is weak.
const (
	TLPNone    = "none"
	TLPWhite   = "white"
	TLPGreen   = "green"
	TLPAmber   = "amber"
	TLPRed     = "red"
	DefaultTLP = TLPAmber
)

// tlpCreated is when the standard's marks were made.
const tlpCreated = "2017-01-20T00:00:00.000Z"

// tlpIDs are the identifiers STIX 2.1 fixes for its four marks, so that
// every producer's bundle names the same object.
var tlpIDs = map[string]string{
	TLPWhite: "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
	TLPGreen: "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
	TLPAmber: "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
	TLPRed:   "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}

// TLPNames lists what -tlp takes.
func TLPNames() []string { return []string{TLPWhite, "clear", TLPGreen, TLPAmber, TLPRed, TLPNone} }

// tlp reads a mark as named: any case, with or without "TLP:" before it.
// clear is the newer name of white, and is written as white: the mark the
// standard defines. No name is the default, and none no mark at all.
func tlp(name string) (string, error) {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.TrimSpace(strings.TrimPrefix(n, "tlp:"))
	switch n {
	case "":
		return DefaultTLP, nil
	case "clear":
		return TLPWhite, nil
	case TLPNone, TLPWhite, TLPGreen, TLPAmber, TLPRed:
		return n, nil
	}
	return "", fmt.Errorf("tlp %q: use %s", name, strings.Join(TLPNames(), ", "))
}

// marking is the standard's marking definition of a mark.
func marking(mark string) Object {
	return Object{Type: typeMarking, SpecVersion: SpecVersion, ID: tlpIDs[mark], Created: tlpCreated,
		DefinitionType: "tlp", Name: "TLP:" + strings.ToUpper(mark), Definition: map[string]string{"tlp": mark}}
}
