// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"strings"
	"sync"
)

//go:embed subprocessors.json
var subprocessorsJSON []byte

// SubprocessorRelation is the relation from a page's URL to an Organization
// the page names as processing data on its publisher's behalf.
const SubprocessorRelation = "subprocessor"

// Subprocessors is how a crawled page's list of subprocessors is read.
// Loaded from subprocessors.json; see that file's _about.
type Subprocessors struct {
	License       string   `json:"_license"`
	About         string   `json:"_about"`
	PageMarkers   []string `json:"page_markers"`
	NameColumns   []string `json:"name_columns"`
	MaxNameLength int      `json:"max_name_length"`
	MaxNames      int      `json:"max_names"`
	Sources       []string `json:"sources"`
}

var loadSubprocessors = sync.OnceValue(func() Subprocessors {
	var c Subprocessors
	dec := json.NewDecoder(bytes.NewReader(subprocessorsJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		panic("subprocessors.json: " + err.Error())
	}
	if len(c.PageMarkers) == 0 || len(c.NameColumns) == 0 || c.MaxNameLength <= 0 || c.MaxNames <= 0 ||
		len(c.Sources) == 0 {
		panic("subprocessors.json: page_markers, name_columns, max_name_length, max_names and sources are required")
	}
	for i, m := range c.PageMarkers {
		c.PageMarkers[i] = strings.ToLower(m)
	}
	for i, n := range c.NameColumns {
		c.NameColumns[i] = strings.ToLower(n)
	}
	return c
})

// SubprocessorCatalog returns how a page's list of subprocessors is read.
func SubprocessorCatalog() Subprocessors { return loadSubprocessors() }

// IsSubprocessorPage reports whether a page's title or URL path says it
// lists subprocessors.
func (c Subprocessors) IsSubprocessorPage(title, path string) bool {
	title, path = strings.ToLower(title), strings.ToLower(path)
	for _, m := range c.PageMarkers {
		if strings.Contains(title, m) || strings.Contains(path, m) {
			return true
		}
	}
	return false
}
