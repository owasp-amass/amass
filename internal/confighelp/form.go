// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0
package confighelp

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// Form is how a page shows the configuration: groups of settings, each with
// words a reader understands and the control that changes it.
type Form struct {
	Groups []FormGroup `json:"groups"`
}

// FormGroup is one group of settings; Part is the part of the menu it is in.
type FormGroup struct {
	ID     string      `json:"id"`
	Title  string      `json:"title"`
	Part   string      `json:"part"`
	About  string      `json:"about"`
	Fields []FormField `json:"fields"`
}

// FormField is one setting of the form. Path is where it is in the file,
// with dots; Describe names its catalog entry when that is another, and
// Covers the other entries it stands for.
type FormField struct {
	Path     string            `json:"path"`
	Title    string            `json:"title"`
	About    string            `json:"about"`
	Control  string            `json:"control"`
	Describe string            `json:"describe,omitempty"`
	Covers   []string          `json:"covers,omitempty"`
	Choices  map[string]string `json:"choices,omitempty"`
	Min      *float64          `json:"min,omitempty"`
	Max      *float64          `json:"max,omitempty"`
	Unit     string            `json:"unit,omitempty"`
	// Parts are a group's own settings: name, title and control.
	Parts [][3]string `json:"parts,omitempty"`
	// Value is what the pairs of a "pairs" control hold.
	Value string `json:"value,omitempty"`
	Lines bool   `json:"lines,omitempty"`
	Wide  bool   `json:"wide,omitempty"`
	Fold  bool   `json:"fold,omitempty"`
	// More, Default and Example are the catalog's.
	More    string `json:"more,omitempty"`
	Default string `json:"default,omitempty"`
	Example string `json:"example,omitempty"`
}

// formControls are the controls a page has.
var formControls = map[string]bool{"text": true, "file": true, "switch": true, "number": true, "decimal": true,
	"duration": true, "choice": true, "list": true, "numbers": true, "words": true, "parts": true, "pairs": true,
	"rules": true}

var loadForm = sync.OnceValues(func() (*Form, error) {
	var f Form
	if err := json.Unmarshal(semantics.File("config_form.json"), &f); err != nil {
		return nil, fmt.Errorf("config_form.json: %w", err)
	}
	cat, err := Load()
	if err != nil {
		return nil, err
	}
	for _, g := range f.Groups {
		for i := range g.Fields {
			x := &g.Fields[i]
			if x.Path == "" || x.Title == "" || !formControls[x.Control] {
				return nil, fmt.Errorf("config_form.json: %s needs a path, a title and a control", x.Path)
			}
			entry := x.Describe
			if entry == "" {
				entry = x.Path
			}
			if d, ok := cat.Lookup(entry); ok {
				x.More, x.Default, x.Example = d.Description, d.Default, d.Example
			} else if len(x.Covers) == 0 {
				return nil, fmt.Errorf("config_form.json: %s is not in the catalog", entry)
			}
		}
	}
	return &f, nil
})

// LoadForm returns the form, with what the catalog says of each setting.
func LoadForm() (*Form, error) { return loadForm() }

// path is where a field is in the file.
func (f FormField) path() []string { return strings.Split(f.Path, ".") }

// unknown returns the settings of a file that no field stands for, which
// Amass passes over: often a name that is misspelled. Of those below one
// another, the topmost.
func (f *Form) unknown(lines []SettingLine) []string {
	var out []string
	for _, l := range lines {
		at := strings.Join(l.Path, ".")
		if !f.knows(l.Path) && !slices.ContainsFunc(out, func(u string) bool { return strings.HasPrefix(at, u+".") }) {
			out = append(out, at)
		}
	}
	return out
}

// knows reports whether a path is a setting's, leads to one, or is a part
// of one.
func (f *Form) knows(path []string) bool {
	at := strings.Join(path, ".")
	for _, g := range f.Groups {
		for _, x := range g.Fields {
			under, within := strings.CutPrefix(at, x.Path+".")
			switch {
			case at == x.Path || strings.HasPrefix(x.Path, at+"."):
				return true
			case within && (x.Control != "parts" || slices.ContainsFunc(x.Parts,
				func(p [3]string) bool { return p[0] == under || strings.HasPrefix(under, p[0]+".") })):
				return true
			}
		}
	}
	return false
}
