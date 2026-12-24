// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0
package confighelp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// The settings of a configuration file are changed in its text, line by
// line, so that the comments, the blank lines and the order a person gave
// it stay as they are: writing it anew from what it holds would lose them.

// Edit is one change to a configuration's text: the setting at Path takes
// Value, given as JSON, or is taken out when Value is absent or null.
type Edit struct {
	Path  []string        `json:"path"`
	Value json.RawMessage `json:"value,omitempty"`
}

// errNotSettings is what a file that is not a map of settings is told.
var errNotSettings = errors.New("the file does not hold settings by name")

// ApplyEdits makes the changes in order and returns the text.
func ApplyEdits(content string, edits []Edit) (string, error) {
	for _, e := range edits {
		if len(e.Path) == 0 || slices.Contains(e.Path, "") {
			return "", errors.New("a change names no setting")
		}
		var err error
		if v := bytes.TrimSpace(e.Value); len(v) == 0 || bytes.Equal(v, []byte("null")) {
			content, err = unset(content, e.Path)
		} else {
			content, err = set(content, e.Path, v)
		}
		if err != nil {
			return "", fmt.Errorf("%s: %w", strings.Join(e.Path, "."), err)
		}
	}
	return content, nil
}

// entry is a key of a mapping in the text: the lines it takes, from 0, end
// excluded, and how far in it starts.
type entry struct {
	key, value *yaml.Node
	start, end int
	indent     int
}

// textDoc is a configuration's text and what it parses to.
type textDoc struct {
	lines []string
	root  *yaml.Node
}

func parseText(content string) (*textDoc, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(content), &doc); err != nil {
		return nil, err
	}
	d := &textDoc{lines: strings.Split(strings.TrimRight(content, "\n"), "\n")}
	if strings.TrimSpace(content) == "" {
		d.lines = nil
	}
	if len(doc.Content) > 0 {
		d.root = doc.Content[0]
		if d.root.Kind != yaml.MappingNode {
			if d.root.Tag == "!!null" {
				d.root = nil
				return d, nil
			}
			return nil, errNotSettings
		}
	}
	return d, nil
}

func (d *textDoc) text() string {
	if len(d.lines) == 0 {
		return ""
	}
	return strings.Join(d.lines, "\n") + "\n"
}

// indentOf is how far in a line starts, and -1 for one that holds nothing
// but blanks or a comment.
func indentOf(line string) int {
	t := strings.TrimLeft(line, " ")
	if t = strings.TrimSpace(t); t == "" || strings.HasPrefix(t, "#") {
		return -1
	}
	return len(line) - len(strings.TrimLeft(line, " "))
}

// find is the entry of key in a mapping written over lines.
func (d *textDoc) find(m *yaml.Node, key string) (entry, bool) {
	if m == nil || m.Kind != yaml.MappingNode {
		return entry{}, false
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		k, v := m.Content[i], m.Content[i+1]
		if k.Value != key {
			continue
		}
		e := entry{key: k, value: v, start: k.Line - 1, indent: k.Column - 1}
		e.end = d.blockEnd(e)
		return e, true
	}
	return entry{}, false
}

// blockEnd is the line after the last an entry takes: those further in than
// its key, and a list's items written level with it. Comments and blank
// lines after the last of them belong to what follows.
func (d *textDoc) blockEnd(e entry) int {
	end := e.start + 1
	for i := e.start + 1; i < len(d.lines); i++ {
		in := indentOf(d.lines[i])
		if in < 0 {
			continue
		}
		item := e.value.Kind == yaml.SequenceNode && in == e.indent &&
			strings.HasPrefix(strings.TrimLeft(d.lines[i], " "), "-")
		if in <= e.indent && !item {
			break
		}
		end = i + 1
	}
	return end
}

// flow reports whether a mapping or list is written in one line's brackets.
func flow(n *yaml.Node) bool { return n != nil && n.Style&yaml.FlowStyle != 0 && len(n.Content) > 0 }

// valueNode reads a JSON value into the node that writes it as a person
// would: blocks, and quotes only where they are needed.
func valueNode(raw json.RawMessage) (*yaml.Node, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) != 1 {
		return nil, errors.New("the value could not be read")
	}
	plain(doc.Content[0])
	return doc.Content[0], nil
}

func plain(n *yaml.Node) {
	n.Style, n.Line, n.Column = 0, 0, 0
	for _, c := range n.Content {
		plain(c)
	}
}

// render writes a key and its value as lines, in from the left margin.
func render(key string, value *yaml.Node, indent int) ([]string, error) {
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	k := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}
	if err := enc.Encode(&yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{k, value}}); err != nil {
		return nil, err
	}
	_ = enc.Close()

	out := strings.Split(strings.TrimRight(b.String(), "\n"), "\n")
	for i, l := range out {
		if l != "" {
			out[i] = strings.Repeat(" ", indent) + l
		}
	}
	return out, nil
}

// set gives the setting at path its value.
func set(content string, path []string, raw json.RawMessage) (string, error) {
	d, err := parseText(content)
	if err != nil {
		return "", err
	}
	value, err := valueNode(raw)
	if err != nil {
		return "", err
	}

	parent, m := entry{indent: -2}, d.root
	for i, key := range path {
		e, ok := d.find(m, key)
		if !ok {
			// the names not in the file yet hold the value
			for j := len(path) - 1; j > i; j-- {
				k := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: path[j]}
				value = &yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{k, value}}
			}
			return d.insert(parent, m, key, value)
		}
		if i == len(path)-1 {
			return d.replace(e, value)
		}
		if flow(e.value) {
			// written in brackets: the whole of it is written anew
			setNode(e.value, path[i+1:], value)
			plain(e.value)
			e.value.Style = yaml.FlowStyle
			return d.replace(e, e.value)
		}
		if e.value.Kind != yaml.MappingNode && e.value.Tag != "!!null" {
			return "", fmt.Errorf("%s is not a group of settings", strings.Join(path[:i+1], "."))
		}
		parent, m = e, e.value
	}
	return "", errors.New("a change names no setting")
}

func setNode(m *yaml.Node, path []string, value *yaml.Node) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value != path[0] {
			continue
		}
		if len(path) > 1 && m.Content[i+1].Kind == yaml.MappingNode {
			setNode(m.Content[i+1], path[1:], value)
			return
		}
		for j := len(path) - 1; j > 0; j-- {
			k := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: path[j]}
			value = &yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{k, value}}
		}
		m.Content[i+1] = value
		return
	}
	k := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: path[0]}
	if len(path) > 1 {
		sub := &yaml.Node{Kind: yaml.MappingNode}
		setNode(sub, path[1:], value)
		value = sub
	}
	m.Content = append(m.Content, k, value)
}

// replace writes an entry's value anew. A list keeps the lines, and so the
// comments, of the items it still holds.
func (d *textDoc) replace(e entry, value *yaml.Node) (string, error) {
	if lines, ok := d.keepItems(e, value); ok {
		return d.splice(e.start, e.end, lines), nil
	}
	if flow(e.value) && value.Kind == e.value.Kind && len(value.Content) > 0 {
		value.Style = yaml.FlowStyle // brackets stay brackets
	}
	lines, err := render(e.key.Value, value, e.indent)
	if err != nil {
		return "", err
	}
	// the comment after a value stays beside the new one
	for _, c := range []string{e.value.LineComment, e.key.LineComment} {
		if c != "" {
			lines[0] += " " + c
			break
		}
	}
	return d.splice(e.start, e.end, lines), nil
}

// keepItems is the text of a list of single values with the items it no
// longer holds taken out and the new ones added, when only that changed.
func (d *textDoc) keepItems(e entry, value *yaml.Node) ([]string, bool) {
	old := e.value
	if old.Kind != yaml.SequenceNode || value.Kind != yaml.SequenceNode || flow(old) || len(old.Content) == 0 ||
		len(value.Content) == 0 {
		return nil, false
	}
	single := func(n *yaml.Node) bool { return n.Kind == yaml.ScalarNode && !strings.Contains(n.Value, "\n") }
	if slices.ContainsFunc(old.Content, func(n *yaml.Node) bool { return !single(n) }) ||
		slices.ContainsFunc(value.Content, func(n *yaml.Node) bool { return !single(n) }) {
		return nil, false
	}

	next := 0
	gone := map[int]bool{}
	for _, item := range old.Content {
		if next < len(value.Content) && value.Content[next].Value == item.Value {
			next++
			continue
		}
		gone[item.Line-1] = true
	}
	// what remains must be new, at the end: anything else changed the order
	for _, v := range value.Content[next:] {
		if slices.ContainsFunc(old.Content, func(n *yaml.Node) bool { return n.Value == v.Value }) {
			return nil, false
		}
	}

	var out []string
	for i := e.start; i < e.end; i++ {
		if !gone[i] {
			out = append(out, d.lines[i])
		}
	}
	first := old.Content[0]
	dash := strings.Repeat(" ", strings.Index(d.lines[first.Line-1], "-"))
	for _, v := range value.Content[next:] {
		lines, err := render("x", v, 0)
		if err != nil || len(lines) != 1 {
			return nil, false
		}
		out = append(out, dash+"- "+strings.TrimPrefix(lines[0], "x: "))
	}
	return out, true
}

// insert adds a key to a mapping, after what it holds; at the top level, at
// the end of the file.
func (d *textDoc) insert(parent entry, m *yaml.Node, key string, value *yaml.Node) (string, error) {
	indent, at := parent.indent+2, len(d.lines)
	if parent.key != nil && m.Kind == yaml.MappingNode && len(m.Content) > 0 {
		last, _ := d.find(m, m.Content[len(m.Content)-2].Value)
		indent, at = last.indent, last.end
	} else if parent.key != nil {
		at = parent.start + 1
		if m.Kind == yaml.MappingNode {
			// an empty {} gives way to what is written below it
			d.lines[parent.start] = strings.Repeat(" ", parent.indent) + parent.key.Value + ":"
		}
	}
	lines, err := render(key, value, indent)
	if err != nil {
		return "", err
	}
	if parent.key == nil && at > 0 && strings.TrimSpace(d.lines[at-1]) != "" {
		lines = append([]string{""}, lines...)
	}
	return d.splice(at, at, lines), nil
}

// unset takes a setting out, and the groups it leaves empty.
func unset(content string, path []string) (string, error) {
	d, err := parseText(content)
	if err != nil {
		return "", err
	}

	m := d.root
	var chain []entry
	for i, key := range path {
		e, ok := d.find(m, key)
		if !ok {
			return content, nil
		}
		if i < len(path)-1 && flow(e.value) {
			unsetNode(e.value, path[i+1:])
			if len(e.value.Content) > 0 {
				plain(e.value)
				e.value.Style = yaml.FlowStyle
				return d.replace(e, e.value)
			}
			path = path[:i+1]
		}
		chain = append(chain, e)
		if len(chain) == len(path) {
			break
		}
		m = e.value
	}

	// a group holding only this, and no comment of its own, goes with it
	i := len(chain) - 1
	for i > 0 && len(chain[i-1].value.Content) == 2 && !d.commented(chain[i-1], chain[i]) {
		i--
	}
	return d.splice(chain[i].start, chain[i].end, nil), nil
}

func unsetNode(m *yaml.Node, path []string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value != path[0] {
			continue
		}
		if len(path) > 1 {
			unsetNode(m.Content[i+1], path[1:])
			if len(m.Content[i+1].Content) > 0 {
				return
			}
		}
		m.Content = slices.Delete(m.Content, i, i+2)
		return
	}
}

// commented reports whether a group holds comments besides an entry's own
// lines.
func (d *textDoc) commented(group, e entry) bool {
	for i := group.start + 1; i < group.end; i++ {
		if (i < e.start || i >= e.end) && strings.HasPrefix(strings.TrimSpace(d.lines[i]), "#") {
			return true
		}
	}
	return false
}

func (d *textDoc) splice(from, to int, lines []string) string {
	d.lines = slices.Concat(d.lines[:from], lines, d.lines[to:])
	return d.text()
}

// Lines tells where in the text each setting is: the first line of each
// name, counted from 1, and its last, by its path joined with a NUL.
func Lines(content string) (map[string][2]int, error) {
	d, err := parseText(content)
	if err != nil {
		return nil, err
	}
	out := map[string][2]int{}
	var walk func(m *yaml.Node, under string)
	walk = func(m *yaml.Node, under string) {
		if m == nil || m.Kind != yaml.MappingNode {
			return
		}
		for i := 0; i+1 < len(m.Content); i += 2 {
			key := m.Content[i].Value
			e, _ := d.find(m, key)
			out[under+key] = [2]int{e.start + 1, max(e.end, e.start+1)}
			if !flow(e.value) {
				walk(e.value, under+key+"\x00")
			}
		}
	}
	walk(d.root, "")
	return out, nil
}
