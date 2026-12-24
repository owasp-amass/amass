// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0
package config

import "maps"

// UseStoreOf makes a configuration loaded from another file keep its results
// where main does: the same database, the same engine and the same review
// journal, whatever its own file says of them. A file that says nothing of
// the AI settings takes main's.
func (c *Config) UseStoreOf(main *Config) {
	c.GraphDBs, c.EngineAPI, c.Dir = main.GraphDBs, main.EngineAPI, main.Dir
	c.Options = maps.Clone(c.Options)
	if c.Options == nil {
		c.Options = map[string]interface{}{}
	}
	for _, key := range []string{"database", "engine"} {
		delete(c.Options, key)
		if v, ok := main.Options[key]; ok {
			c.Options[key] = v
		}
	}

	if c.AI == nil {
		c.AI = main.AI
		if v, ok := main.Options["ai"]; ok {
			c.Options["ai"] = v
		}
		return
	}
	journal := ""
	if main.AI != nil {
		journal = main.AI.Journal
	}
	ai := *c.AI
	ai.Journal = journal
	c.AI = &ai
	if m, ok := c.Options["ai"].(map[string]interface{}); ok {
		m = maps.Clone(m)
		delete(m, "journal")
		if journal != "" {
			m["journal"] = journal
		}
		c.Options["ai"] = m
	}
}
