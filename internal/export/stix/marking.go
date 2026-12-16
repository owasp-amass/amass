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
	TLPNone        = "none"
	TLPWhite       = "white"
	TLPGreen       = "green"
	TLPAmber       = "amber"
	TLPAmberStrict = "amber+strict"
	TLPRed         = "red"
	DefaultTLP     = TLPAmber
)

// The standard's four marks were made at tlpCreated. TLP:AMBER+STRICT is
// a mark of TLP 2.0, which STIX 2.1 carries through the extension OASIS
// publishes for it: tlp2Created and tlp2Extension are that extension's.
const (
	tlpCreated    = "2017-01-20T00:00:00.000Z"
	tlp2Created   = "2022-10-01T00:00:00.000Z"
	tlp2Extension = "extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d"
)

// tlpIDs are the identifiers fixed for the marks, the standard's four and
// the extension's one, so that every producer's bundle names the same
// object.
var tlpIDs = map[string]string{
	TLPWhite:       "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
	TLPGreen:       "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
	TLPAmber:       "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
	TLPAmberStrict: "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003",
	TLPRed:         "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}

// TLPNames lists what -tlp takes.
func TLPNames() []string {
	return []string{TLPWhite, "clear", TLPGreen, TLPAmber, TLPAmberStrict, TLPRed, TLPNone}
}

// tlp reads a mark as named: any case, with or without "TLP:" before it.
// clear is the newer name of white, and is written as white: the mark the
// standard itself defines, which every platform reads. No name is the
// default, and none no mark at all.
func tlp(name string) (string, error) {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.TrimSpace(strings.TrimPrefix(n, "tlp:"))
	switch n {
	case "":
		return DefaultTLP, nil
	case "clear":
		return TLPWhite, nil
	case "amber-strict", "amber_strict":
		return TLPAmberStrict, nil
	case TLPNone, TLPWhite, TLPGreen, TLPAmber, TLPAmberStrict, TLPRed:
		return n, nil
	}
	return "", fmt.Errorf("tlp %q: use %s", name, strings.Join(TLPNames(), ", "))
}

// marking is the marking definition of a mark: the standard's own, or
// for TLP:AMBER+STRICT the one the TLP 2.0 extension defines.
func marking(mark string) Object {
	o := Object{Type: typeMarking, SpecVersion: SpecVersion, ID: tlpIDs[mark], Created: tlpCreated,
		Name: "TLP:" + strings.ToUpper(mark)}
	if mark == TLPAmberStrict {
		o.Created = tlp2Created
		o.Extensions = map[string]map[string]string{tlp2Extension: {"extension_type": "property-extension",
			"tlp_2_0": mark}}
		return o
	}
	o.DefinitionType, o.Definition = "tlp", map[string]string{"tlp": mark}
	return o
}

// Mark reads a mark as -tlp names it, as a bundle carries it: white (for
// clear too), green, amber, amber+strict, red or none; empty is
// DefaultTLP. Other exports that carry a mark read it the same way.
func Mark(name string) (string, error) { return tlp(name) }
