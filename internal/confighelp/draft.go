// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package confighelp

import (
	"fmt"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// Draft is a configuration as the page works on it.
type Draft struct {
	// Name is the file it was read from, empty for an example, and Version
	// what that file was.
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
	Content string `json:"content"`
	// Values is what the text holds, and Lines where each setting is in it.
	Values any           `json:"values"`
	Lines  []SettingLine `json:"lines"`
	// Error is why Amass would not accept it; Warnings what a user should be
	// told of one it does.
	Error    string   `json:"error,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

type SettingLine struct {
	Path []string `json:"path"`
	From int      `json:"from"`
	To   int      `json:"to"`
}

// Draft reads a draft's text, as the file named.
func (f Files) Draft(name, content string) Draft {
	d := Draft{Content: content, Values: map[string]any{}, Lines: []SettingLine{}}
	path := f.Current
	if p, err := f.Path(name); err == nil && name != "" {
		path = p
	}

	var values map[string]any
	if err := yaml.Unmarshal([]byte(content), &values); err != nil {
		d.Error = err.Error()
		return d
	}
	if values != nil {
		d.Values = jsonValue(values)
	}
	lines, err := Lines(content)
	if err != nil {
		d.Error = err.Error()
		return d
	}
	for p, at := range lines {
		d.Lines = append(d.Lines, SettingLine{Path: strings.Split(p, "\x00"), From: at[0], To: at[1]})
	}
	slices.SortFunc(d.Lines, func(a, b SettingLine) int {
		if a.From != b.From {
			return a.From - b.From
		}
		return len(a.Path) - len(b.Path)
	})

	// a file that sets nothing leaves every setting as it is
	if len(values) == 0 {
		return d
	}
	edit := ProposedEdit{Content: content, Path: path}
	if err := edit.Validate(); err != nil {
		d.Error = strings.TrimPrefix(err.Error(), "the proposed configuration is not valid: ")
		return d
	}
	d.Warnings = edit.Warnings()
	if form, err := LoadForm(); err == nil {
		if u := form.unknown(d.Lines); len(u) > 0 {
			d.Warnings = append(d.Warnings, "Amass does not know these settings, so it passes over them: "+
				strings.Join(u, ", "))
		}
	}
	return d
}

// jsonValue is a YAML value as JSON can hold it: every name a text.
func jsonValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			t[k] = jsonValue(x)
		}
		return t
	case map[any]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			out[fmt.Sprint(k)] = jsonValue(x)
		}
		return out
	case []any:
		for i, x := range t {
			t[i] = jsonValue(x)
		}
		return t
	}
	return v
}
