// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package zap writes a subject's hosts as a ZAP context: the file ZAP
// exports a context to and imports one from. Each host is one include
// expression that matches every URL of that host and of no other. The
// out entries of an engagement's scope become exclude expressions where
// an expression can say them: a name, every name under one, and an
// address. ZAP matches an expression against the whole URL.
package zap

import (
	"encoding/xml"
	"io"
	"net/netip"
	"regexp"

	"github.com/owasp-amass/amass/v5/internal/export/engagement"
)

// parser is the class of ZAP's standard parameter parser, and its
// settings as ZAP writes them.
const (
	parser       = "org.zaproxy.zap.model.StandardParameterParser"
	parserConfig = `{"kvps":"&","kvs":"=","struct":[]}`
)

// technologies are ZAP's top-level technologies. A context includes a
// technology when it or one above it is listed, and a context that lists
// none has none, which narrows what a scan tries.
var technologies = []string{"Db", "Language", "OS", "SCM", "WS"}

// rest matches what follows a host in a URL: a port, and a path, a query
// or a fragment.
const rest = `(:[0-9]+)?([/?#].*)?`

// Context is a context to write.
type Context struct {
	doc configuration
	// Unwritten counts the out entries no expression says: a network of
	// more than one address and an autonomous system.
	Unwritten int
}

type configuration struct {
	XMLName xml.Name `xml:"configuration"`
	Context context  `xml:"context"`
}

type context struct {
	Name       string     `xml:"name"`
	Desc       string     `xml:"desc"`
	InScope    bool       `xml:"inscope"`
	Include    []string   `xml:"incregexes"`
	Exclude    []string   `xml:"excregexes"`
	Tech       []string   `xml:"tech>include"`
	URLParser  parameters `xml:"urlparser"`
	PostParser parameters `xml:"postparser"`
}

type parameters struct {
	Class  string `xml:"class"`
	Config string `xml:"config"`
}

// Build makes the context called name of hosts, each a name or an
// address, with the out entries as what it excludes.
func Build(name, desc string, hosts []string, out engagement.Entries) Context {
	standard := parameters{Class: parser, Config: parserConfig}
	c := Context{Unwritten: len(out.Systems), doc: configuration{Context: context{Name: name, Desc: desc,
		InScope: true, Tech: technologies, URLParser: standard, PostParser: standard}}}
	ctx := &c.doc.Context
	for _, h := range hosts {
		ctx.Include = append(ctx.Include, only(h))
	}
	for _, n := range out.Names {
		ctx.Exclude = append(ctx.Exclude, only(n))
	}
	for _, n := range out.Under {
		ctx.Exclude = append(ctx.Exclude, `https?://[^/?#]*`+regexp.QuoteMeta("."+n)+rest)
	}
	for _, p := range out.Networks {
		if !p.IsSingleIP() {
			c.Unwritten++
			continue
		}
		ctx.Exclude = append(ctx.Exclude, only(p.Addr().String()))
	}
	return c
}

// only is the expression that matches every URL of one host and of no
// other. A URL writes an IPv6 address in brackets.
func only(host string) string {
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
		host = "[" + host + "]"
	}
	return `https?://` + regexp.QuoteMeta(host) + rest
}

// Includes and Excludes are the expressions of the context.
func (c Context) Includes() []string { return c.doc.Context.Include }

// Excludes are the expressions of what the context excludes.
func (c Context) Excludes() []string { return c.doc.Context.Exclude }

// Write writes the context as ZAP exports one.
func (c Context) Write(w io.Writer) error {
	if _, err := io.WriteString(w, `<?xml version="1.0" encoding="UTF-8" standalone="no"?>`+"\n"); err != nil {
		return err
	}
	enc := xml.NewEncoder(w)
	enc.Indent("", "    ")
	if err := enc.Encode(c.doc); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}
