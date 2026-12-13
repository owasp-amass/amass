// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package burp writes a subject's hosts as the target scope of a Burp
// Suite project: the settings file Burp loads and saves, with advanced
// scope control on. Each host is one include rule that matches that host
// and no other, on any protocol, port and path. The out entries of an
// engagement's scope become exclude rules where Burp has a way to write
// them: a name, every name under one, an address and an IPv4 network.
package burp

import (
	"encoding/json"
	"io"
	"net/netip"
	"regexp"

	"github.com/owasp-amass/amass/v5/internal/export/engagement"
)

// Rule is one URL-matching rule of advanced scope control. Host is a
// regular expression the host name must match, or an IP range; a rule
// with no port and no file matches every port and path.
type Rule struct {
	Enabled  bool   `json:"enabled"`
	Host     string `json:"host"`
	Protocol string `json:"protocol"`
}

// Settings is a project's target scope.
type Settings struct {
	Include, Exclude []Rule
	// Unwritten counts the out entries Burp has no rule for: an IPv6
	// network and an autonomous system.
	Unwritten int
}

// Build makes the scope of hosts, each a name or an address, with the
// out entries as its exclude rules.
func Build(hosts []string, out engagement.Entries) Settings {
	s := Settings{Include: []Rule{}, Exclude: []Rule{}, Unwritten: len(out.Systems)}
	for _, h := range hosts {
		s.Include = append(s.Include, rule(only(h)))
	}
	for _, name := range out.Names {
		s.Exclude = append(s.Exclude, rule(only(name)))
	}
	for _, name := range out.Under {
		s.Exclude = append(s.Exclude, rule("^.*"+regexp.QuoteMeta("."+name)+"$"))
	}
	for _, p := range out.Networks {
		switch {
		case p.IsSingleIP():
			s.Exclude = append(s.Exclude, rule(only(p.Addr().String())))
		case p.Addr().Is4():
			s.Exclude = append(s.Exclude, rule(p.String()))
		default:
			s.Unwritten++
		}
	}
	return s
}

func rule(host string) Rule { return Rule{Enabled: true, Host: host, Protocol: "any"} }

// only is the expression that matches one host and no other. An IPv6
// address is matched with or without the brackets a URL writes it in.
func only(host string) string {
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
		return `^\[?` + regexp.QuoteMeta(host) + `\]?$`
	}
	return "^" + regexp.QuoteMeta(host) + "$"
}

// Write writes the settings as Burp saves them: target.scope alone, so
// that loading the file changes nothing else of a project.
func (s Settings) Write(w io.Writer) error {
	type scope struct {
		Advanced bool   `json:"advanced_mode"`
		Exclude  []Rule `json:"exclude"`
		Include  []Rule `json:"include"`
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "    ")
	return enc.Encode(map[string]map[string]scope{"target": {"scope": {Advanced: true, Exclude: s.Exclude,
		Include: s.Include}}})
}
