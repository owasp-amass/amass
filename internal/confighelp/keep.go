// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package confighelp

import (
	"strings"

	"gopkg.in/yaml.v3"
)

// Keep gives a configuration with only the values at the dotted paths
// named (options.export.splunk), nested as the file nests them; a path the
// file lacks is left out, and none found gives "". Pass it content that
// RedactSecrets has already masked.
func Keep(content string, paths []string) (string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(content), &doc); err != nil {
		return "", err
	}
	src := root(&doc)
	out := &yaml.Node{Kind: yaml.MappingNode}
	for _, p := range paths {
		keys := strings.Split(p, ".")
		n := src
		for _, k := range keys {
			if n = mapValue(n, k); n == nil {
				break
			}
		}
		if n != nil {
			put(out, keys, n)
		}
	}
	if len(out.Content) == 0 {
		return "", nil
	}

	b, err := yaml.Marshal(out)
	return string(b), err
}

// put sets the value at keys in a mapping, making the mappings between.
func put(m *yaml.Node, keys []string, v *yaml.Node) {
	for i, k := range keys {
		next := mapValue(m, k)
		if i == len(keys)-1 {
			if next == nil {
				m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: k}, v)
			}
			return
		}
		if next == nil {
			next = &yaml.Node{Kind: yaml.MappingNode}
			m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: k}, next)
		}
		m = next
	}
}
