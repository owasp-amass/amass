// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"slices"
	"strings"
)

// knownFQDN is the plugin that marks the domains of the scope as ones to ask
// the sources of names about, and finds the names already stored. Those sources
// do nothing without it, and it asks nobody itself, so it runs unless it is
// excluded by name.
const knownFQDN = "Known-FQDN"

// SourceFilter limits an enumeration to some of the engine's plugins, by
// name: its data sources, and those that work on what the sources find, such as
// DNS. It is what amass enum's -include and -exclude set.
type SourceFilter struct {
	// Include are the only plugins that run, when there are any, besides
	// Known-FQDN.
	Include []string `json:"include,omitempty"`
	// Exclude are plugins that do not run, even when Include has them.
	Exclude []string `json:"exclude,omitempty"`
}

// Allows reports whether the plugin runs. Names are compared without regard to
// case.
func (f SourceFilter) Allows(plugin string) bool {
	is := func(name string) bool { return strings.EqualFold(name, plugin) }
	return !slices.ContainsFunc(f.Exclude, is) &&
		(len(f.Include) == 0 || slices.ContainsFunc(f.Include, is) || strings.EqualFold(knownFQDN, plugin))
}

// Keys name what the filter holds, for telling enumerations apart; one that
// lets every plugin run has none.
func (f SourceFilter) Keys() []string {
	var keys []string
	for _, name := range f.Include {
		keys = append(keys, "include|"+strings.ToLower(name))
	}
	for _, name := range f.Exclude {
		keys = append(keys, "exclude|"+strings.ToLower(name))
	}
	return keys
}
