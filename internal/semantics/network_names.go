// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"unicode"
)

//go:embed network_names.json
var networkNamesJSON []byte

// NetNameSearchProperty on an IPNetRecord is the registry search pattern of
// the networks named like it (EXISP-UTICA-*): the record searched for and each
// network the search found carry it.
const NetNameSearchProperty = "net_name_search"

// NetworkNames is the network name catalog. Loaded from network_names.json;
// see that file's _about.
type NetworkNames struct {
	License       string   `json:"_license"`
	About         string   `json:"_about"`
	MinLabel      int      `json:"min_label"`
	GenericLabels []string `json:"generic_labels"`
	Search        struct {
		WhoisServer string `json:"whois_server"`
		URL         string `json:"url"`
		MinPrefix   int    `json:"min_prefix"`
		MaxResults  int    `json:"max_results"`
		Source      string `json:"source"`
	} `json:"search"`
}

// Label returns the label a registered domain gives network names (its first
// label, utica for utica.edu), or "" when it is too short or generic to name
// anyone.
func (n NetworkNames) Label(registered string) string {
	label, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(registered)), ".")
	if len(label) < n.MinLabel || slices.Contains(n.GenericLabels, label) {
		return ""
	}
	return label
}

// Carries reports whether a net name has label (from Label) as one of its
// words.
func (n NetworkNames) Carries(netName, label string) bool {
	if label == "" {
		return false
	}
	return slices.Contains(netNameWords(netName), label)
}

// SearchPattern returns the registry search pattern of the networks named
// like netName: the name without a trailing serial number, followed by *
// (EXISP-UTICA-01 gives EXISP-UTICA-*), or "" when that prefix is shorter than
// the catalog's min_prefix.
func (n NetworkNames) SearchPattern(netName string) string {
	name := strings.ToUpper(strings.TrimSpace(netName))
	// without a serial, the networks whose names extend this one
	prefix := strings.TrimRightFunc(name, unicode.IsDigit)
	if len(strings.TrimFunc(prefix, func(r rune) bool { return !isWordRune(r) })) < n.Search.MinPrefix {
		return ""
	}
	return prefix + "*"
}

func netNameWords(name string) []string {
	return strings.FieldsFunc(strings.ToLower(name), func(r rune) bool { return !isWordRune(r) })
}

func isWordRune(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

var loadNetworkNames = sync.OnceValue(func() NetworkNames {
	var n NetworkNames
	dec := json.NewDecoder(bytes.NewReader(networkNamesJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&n); err != nil {
		panic("network_names.json: " + err.Error())
	}
	if n.MinLabel <= 0 || n.Search.URL == "" || n.Search.WhoisServer == "" || n.Search.MinPrefix <= 0 ||
		n.Search.MaxResults <= 0 || !strings.HasPrefix(n.Search.Source, "https://") {
		panic("network_names.json: min_label and a complete search are required")
	}
	return n
})

// NetworkNamesCatalog returns the network name catalog.
func NetworkNamesCatalog() NetworkNames { return loadNetworkNames() }
