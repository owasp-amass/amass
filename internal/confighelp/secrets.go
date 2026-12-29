// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package confighelp

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// redacted replaces a masked credential value.
const redacted = "***"

// urlPassword finds the password in a URL's value: what a proxy, a database
// or another address is reached with.
var urlPassword = regexp.MustCompile(`^(\s*[A-Za-z][A-Za-z0-9+.-]*://[^:/@\s]*:)(.+)(@[^@]*)$`)

// maskURL hides the password of a URL, and reports whether it has one.
func maskURL(v string) (string, bool) {
	m := urlPassword.FindStringSubmatch(v)
	if m == nil {
		return v, false
	}
	return m[1] + redacted + m[3], true
}

// RedactSecrets returns content with every data source credential value and
// the password of every URL (the database's, a proxy's) masked, so a
// configuration can be shown without its secrets. Everything else is as it
// was written. An empty or comment-only document comes back unchanged.
func RedactSecrets(content string) (string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(content), &doc); err != nil {
		return "", err
	}
	if len(doc.Content) == 0 {
		return content, nil
	}

	creds := false
	walkCreds(root(&doc), func(n *yaml.Node) {
		maskScalars(n)
		creds = true
	})
	lines := strings.Split(content, "\n")
	walkURLs(&doc, "", func(_ string, n *yaml.Node) {
		masked, ok := maskURL(n.Value)
		if !ok {
			return
		}
		was := lines[n.Line-1]
		if lines[n.Line-1] = strings.Replace(was, n.Value, masked, 1); lines[n.Line-1] == was {
			// written over several lines, or escaped: the document is written
			// anew, without it
			creds = true
		}
		n.Value = masked
	})
	if !creds {
		return strings.Join(lines, "\n"), nil
	}
	out, err := yaml.Marshal(&doc)
	if err != nil {
		return "", err
	}

	return string(out), nil
}

// RestoreSecrets puts back into content the passwords that RedactSecrets hid
// from whoever wrote it, taken from current, the file it was written from. A
// hidden password whose setting current does not hold, or holds with another
// address, cannot be put back, and is an error rather than written hidden.
func RestoreSecrets(content, current string) (string, error) {
	var doc, cur yaml.Node
	if err := yaml.Unmarshal([]byte(content), &doc); err != nil {
		return "", err
	}
	known := map[string]string{}
	if err := yaml.Unmarshal([]byte(current), &cur); err == nil {
		walkURLs(&cur, "", func(path string, n *yaml.Node) { known[path] = n.Value })
	}

	lines := strings.Split(content, "\n")
	var failed error
	walkURLs(&doc, "", func(path string, n *yaml.Node) {
		if !strings.Contains(n.Value, ":"+redacted+"@") {
			return
		}
		was := lines[n.Line-1]
		if masked, _ := maskURL(known[path]); masked == n.Value {
			lines[n.Line-1] = strings.Replace(was, n.Value, known[path], 1)
		}
		if lines[n.Line-1] == was && failed == nil {
			failed = fmt.Errorf("the password in %s is hidden (%s): write the password, or leave the setting as it is",
				path, redacted)
		}
	})
	if failed != nil {
		return "", failed
	}
	return strings.Join(lines, "\n"), nil
}

// PasswordChanges returns a line for each URL whose password differs between
// current and proposed while the rest of it does not. A difference of the
// two is shown with their passwords hidden (RedactSecrets), so such a
// change is two lines that read the same, and whoever approves it would
// approve what they were not shown. The line names the setting and never
// either password. A password still hidden in proposed is the file's own
// (RestoreSecrets), and is no change.
func PasswordChanges(current, proposed string) []string {
	var cur, prop yaml.Node
	if yaml.Unmarshal([]byte(current), &cur) != nil || yaml.Unmarshal([]byte(proposed), &prop) != nil {
		return nil
	}
	was := map[string]string{}
	walkURLs(&cur, "", func(path string, n *yaml.Node) { was[path] = n.Value })

	var out []string
	walkURLs(&prop, "", func(path string, n *yaml.Node) {
		old, known := was[path]
		if !known || old == n.Value || strings.Contains(n.Value, ":"+redacted+"@") {
			return
		}
		before, had := maskURL(old)
		after, has := maskURL(n.Value)
		if had && has && before == after {
			out = append(out, fmt.Sprintf("! the password in %s changes (passwords are not shown)", path))
		}
	})
	return out
}

// walkURLs applies fn to each single value of a document, with its path.
func walkURLs(n *yaml.Node, path string, fn func(path string, n *yaml.Node)) {
	switch n.Kind {
	case yaml.DocumentNode:
		for _, c := range n.Content {
			walkURLs(c, path, fn)
		}
	case yaml.SequenceNode:
		for i, c := range n.Content {
			walkURLs(c, fmt.Sprintf("%s[%d]", path, i), fn)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			walkURLs(n.Content[i+1], strings.TrimPrefix(path+"."+n.Content[i].Value, "."), fn)
		}
	case yaml.ScalarNode:
		if strings.Contains(n.Value, "://") {
			fn(path, n)
		}
	}
}

// ContainsSecrets reports whether content sets any data source credential or
// a proxy URL with a password.
// apply_config refuses such content: a model never supplies credentials; the
// operator enters them at a one-time local link.
func ContainsSecrets(content string) bool {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(content), &doc); err != nil {
		return false
	}
	if len(doc.Content) == 0 {
		return false
	}

	found := false
	walkCreds(root(&doc), func(n *yaml.Node) {
		if hasNonEmptyScalar(n) {
			found = true
		}
	})
	walkProxyPasswords(root(&doc), func(*yaml.Node, *url.URL) {
		found = true
	})

	return found
}

// hasNonEmptyScalar reports whether any scalar reachable from n holds a
// value: a credential block sets a secret only when one of its leaves does.
func hasNonEmptyScalar(n *yaml.Node) bool {
	if n == nil {
		return false
	}

	switch n.Kind {
	case yaml.ScalarNode:
		return n.Value != ""
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			if hasNonEmptyScalar(n.Content[i+1]) {
				return true
			}
		}
	case yaml.SequenceNode:
		for _, c := range n.Content {
			if hasNonEmptyScalar(c) {
				return true
			}
		}
	}

	return false
}

// root returns the mapping node at the top of a parsed document, or nil.
func root(doc *yaml.Node) *yaml.Node {
	if doc == nil || len(doc.Content) == 0 {
		return nil
	}

	n := doc.Content[0]
	if n.Kind != yaml.MappingNode {
		return nil
	}

	return n
}

// walkCreds applies fn to the value nodes under each datasources[].creds in a
// configuration's root mapping.
func walkCreds(rootMap *yaml.Node, fn func(*yaml.Node)) {
	if rootMap == nil {
		return
	}

	sources := mapValue(rootMap, "datasources")
	if sources == nil || sources.Kind != yaml.SequenceNode {
		return
	}
	for _, item := range sources.Content {
		if item.Kind != yaml.MappingNode {
			continue
		}
		if creds := mapValue(item, "creds"); creds != nil {
			fn(creds)
		}
	}
}

// proxyOptions are the options that may hold a proxy URL.
var proxyOptions = []string{"active_route"}

// walkProxyPasswords applies fn to each proxy URL under options that carries
// a password, with the URL parsed.
func walkProxyPasswords(rootMap *yaml.Node, fn func(*yaml.Node, *url.URL)) {
	opts := mapValue(rootMap, "options")
	for _, key := range proxyOptions {
		n := mapValue(opts, key)
		if n == nil || n.Kind != yaml.ScalarNode || !strings.Contains(n.Value, "://") {
			continue
		}

		u, err := url.Parse(strings.TrimSpace(n.Value))
		if err != nil || u.User == nil {
			continue
		}
		// one shown hidden is the file's own, which is put back
		if pw, set := u.User.Password(); set && pw != redacted {
			fn(n, u)
		}
	}
}

// mapValue returns the value node for key in a mapping node, or nil.
func mapValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}

	return nil
}

// maskScalars replaces every scalar value reachable from n with the redaction
// marker, leaving mapping keys in place.
func maskScalars(n *yaml.Node) {
	if n == nil {
		return
	}

	switch n.Kind {
	case yaml.ScalarNode:
		if n.Value != "" {
			n.Value = redacted
			n.Tag = "!!str"
			n.Style = 0
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			maskScalars(n.Content[i+1])
		}
	case yaml.SequenceNode:
		for _, c := range n.Content {
			maskScalars(c)
		}
	case yaml.AliasNode:
		// An alias to masked content is already covered; nothing to do.
	default:
	}
}
