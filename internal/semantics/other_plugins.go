// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import (
	"encoding/json"
	"strings"
	"sync"
)

// otherPlugins are the plugins of other_plugins.json, by name in lower case.
var otherPlugins = sync.OnceValue(func() map[string]string {
	var f struct {
		Plugins map[string]string `json:"plugins"`
	}
	if err := json.Unmarshal(File("other_plugins.json"), &f); err != nil {
		panic("other_plugins.json: " + err.Error())
	}

	out := make(map[string]string, len(f.Plugins))
	for name, does := range f.Plugins {
		out[strings.ToLower(name)] = does
	}
	return out
})

// IsDataSource reports whether a plugin of the engine asks a service that is
// not the target's about it. The others work on what the data sources find:
// they ask DNS, the target's hosts or nobody. Case does not matter.
func IsDataSource(plugin string) bool {
	_, other := otherPlugins()[strings.ToLower(plugin)]
	return !other
}
