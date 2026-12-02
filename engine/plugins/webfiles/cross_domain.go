// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package webfiles

import (
	"bytes"
	"context"
	"encoding/xml"
	"io"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdns "github.com/owasp-amass/amass/v5/internal/net/dns"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// crossDomain records the domains a host's cross-domain policy files
// (crossdomain.xml, clientaccesspolicy.xml) let load its content, as the
// file's allowed_origin FQDNs. In-scope names are dispatched; the rest are
// stored as context.
type crossDomain struct {
	name    string
	log     *slog.Logger
	source  *et.Source
	catalog semantics.CrossDomainFiles
}

// NewCrossDomain returns the plugin that reads cross-domain policy files.
func NewCrossDomain() et.Plugin {
	return &crossDomain{
		name:   "Cross-Domain-Policy",
		source: &et.Source{Name: "Cross-Domain-Policy", Confidence: 90},
	}
}

func (c *crossDomain) Name() string { return c.name }

func (c *crossDomain) Start(r et.Registry) error {
	c.log = r.Log().WithGroup("plugin").With("name", c.name)
	c.catalog = semantics.WebFilesCatalog().CrossDomain

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       c,
		Name:         c.name + "-Handler",
		Position:     41,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.URL), string(oam.FQDN)},
		EventType:    oam.Service,
		Callback:     c.check,
	}); err != nil {
		return err
	}

	c.log.Info("Plugin started")
	return nil
}

func (c *crossDomain) Stop() { c.log.Info("Plugin stopped") }

func (c *crossDomain) check(e *et.Event) error {
	host, err := support.WebHostToCheck(e, oam.FQDN, c.source, c.name)
	if err != nil || host == "" {
		return err
	}
	ck := support.NewWebCheck(e, c.source)
	defer ck.Done()

	for _, p := range c.catalog.Paths {
		raw := "https://" + host + p
		body, err := support.ProbeBody(e, host, raw, c.catalog.MaxBytes)
		ck.Saw(err)
		if err != nil {
			continue
		}
		if domains := parseCrossDomain(body, c.catalog.MaxDomains); len(domains) > 0 {
			c.store(e, host, raw, domains)
		}
	}
	return nil
}

// store records the policy file's URL, joined to its host, and each domain
// it names.
func (c *crossDomain) store(e *et.Event, host, raw string, domains []string) {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), time.Minute)
	defer cancel()

	if ent := support.StoreHostFile(ctx, e.Session, raw, host, c.source); ent != nil {
		linkHosts(ctx, e, ent, "allowed_origin", domains, c.source)
	}
}

// linkHosts joins a web file's URL to each host it names under label and
// dispatches the hosts in scope.
func linkHosts(ctx context.Context, e *et.Event, ent *dbt.Entity, label string, hosts []string, src *et.Source) {
	var dispatch []*dbt.Entity
	for _, h := range hosts {
		fq := support.LinkAsset(ctx, e.Session, ent, label, &oamdns.FQDN{Name: h}, src)
		if fq != nil && support.HostInScope(e, h) {
			dispatch = append(dispatch, fq)
		}
	}
	support.ProcessFQDNsWithSource(e, dispatch, src)
}

// parseCrossDomain returns the domains a cross-domain policy file names, once
// each: the domain attribute of a Flash policy's allow-access-from and
// allow-http-request-headers-from elements, and the host of the uri attribute
// of a Silverlight policy's domain elements. A bare * names no domain, a
// leading *. is dropped, and addresses are skipped.
func parseCrossDomain(body []byte, max int) []string {
	var out []string
	seen := map[string]bool{}
	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.Strict = false
	dec.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	for len(out) < max {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		var attr string
		switch strings.ToLower(se.Name.Local) {
		case "allow-access-from", "allow-http-request-headers-from":
			attr = "domain"
		case "domain":
			attr = "uri"
		default:
			continue
		}
		for _, a := range se.Attr {
			if strings.EqualFold(a.Name.Local, attr) {
				if d := policyDomain(a.Value); d != "" && !seen[d] {
					seen[d] = true
					out = append(out, d)
				}
			}
		}
	}
	return out
}

// policyDomain returns the domain name a policy value names, or "".
func policyDomain(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if i := strings.Index(v, "://"); i >= 0 {
		v = v[i+3:]
	}
	if i := strings.IndexAny(v, "/?#"); i >= 0 {
		v = v[:i]
	}
	if h, _, err := net.SplitHostPort(v); err == nil {
		v = h
	}
	// what is left is a domain only when it reads as a host name: no
	// wildcard inside it, no address, no characters a name cannot hold
	return amassdns.HostName(strings.TrimPrefix(v, "*."))
}
