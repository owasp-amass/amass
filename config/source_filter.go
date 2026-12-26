// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"slices"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// SourceFilter limits which of the engine's plugins an enumeration runs, by
// name. It is what amass enum's -include and -exclude set.
type SourceFilter struct {
	// Include are the only data sources asked, when there are any. The
	// plugins that work on what the sources find, such as DNS, run besides
	// (semantics.IsDataSource).
	Include []string `json:"include,omitempty"`
	// Exclude are data sources and other plugins that do not run, even when
	// Include has them.
	Exclude []string `json:"exclude,omitempty"`
}

// Allows reports whether the plugin runs. Names are compared without regard to
// case.
func (f SourceFilter) Allows(plugin string) bool {
	is := func(name string) bool { return strings.EqualFold(name, plugin) }
	return !slices.ContainsFunc(f.Exclude, is) &&
		(len(f.Include) == 0 || slices.ContainsFunc(f.Include, is) || !semantics.IsDataSource(plugin))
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
