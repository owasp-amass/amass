// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/config"
	et "github.com/owasp-amass/amass/v6/engine/types"
	amassdns "github.com/owasp-amass/amass/v6/internal/net/dns"
	amasshttp "github.com/owasp-amass/amass/v6/internal/net/http"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"golang.org/x/time/rate"
)

// NameSource describes a data source that is asked for the host names below
// a domain, in one request or a page at a time.
type NameSource struct {
	// Name is the plugin, data source and provenance name.
	Name string
	// Every is the time between two requests.
	Every time.Duration
	// Credentials are the credential fields the source needs, or nil when it
	// answers without any.
	Credentials []string
	// Pages is the most pages asked for of one domain; zero is one.
	Pages int
	// Request builds the request for a page, counted from 1, of the names
	// below domain. cred is empty when none are configured, and the answer
	// nil when it lacks what the source needs.
	Request func(domain string, cred *config.Credentials, page int) *amasshttp.Request
	// Parse reads an answer's names, which may be URLs or have a port, and
	// whether there is another page.
	Parse func(domain, body string) (names []string, more bool, err error)
}

type nameSearch struct {
	src    NameSource
	log    *slog.Logger
	rlimit *rate.Limiter
	source *et.Source
}

// NewNameSearch returns the plugin that asks src about each registered
// domain in scope, once in its TTL.
func NewNameSearch(src NameSource) et.Plugin { return newNameSearch(src) }

func newNameSearch(src NameSource) *nameSearch {
	return &nameSearch{
		src:    src,
		rlimit: rate.NewLimiter(rate.Every(src.Every), 1),
		source: &et.Source{Name: src.Name, Confidence: 80},
	}
}

func (n *nameSearch) Name() string { return n.src.Name }

// CredentialFields names the credentials the data source needs.
func (n *nameSearch) CredentialFields() []string { return n.src.Credentials }

func (n *nameSearch) Start(r et.Registry) error {
	n.log = r.Log().WithGroup("plugin").With("name", n.src.Name)

	if err := n.register(r, n); err != nil {
		return err
	}

	n.log.Info("Plugin started")
	return nil
}

func (n *nameSearch) Stop() { n.log.Info("Plugin stopped") }

// register adds the handler of the source's names to those of plugin p.
func (n *nameSearch) register(r et.Registry, p et.Plugin) error {
	return r.RegisterHandler(&et.Handler{
		Plugin:       p,
		Name:         n.src.Name + "-Names-Handler",
		Position:     25,
		MaxInstances: MidHandlerInstances,
		Transforms:   []string{string(oam.FQDN)},
		EventType:    oam.FQDN,
		Callback:     n.check,
	})
}

func (n *nameSearch) check(e *et.Event) error {
	fqdn, ok := e.Entity.Asset.(*oamdns.FQDN)
	if !ok {
		return errors.New("failed to extract the FQDN asset")
	}
	if !HasSLDInScope(e) {
		return nil
	}

	creds := configuredCredentials(e.Session.Config(), n.src.Name)
	if len(n.src.Credentials) == 0 {
		creds = append(creds, &config.Credentials{})
	}
	var usable []*config.Credentials
	for _, cred := range creds {
		if n.src.Request(fqdn.Name, cred, 1) != nil {
			usable = append(usable, cred)
		}
	}
	if len(usable) == 0 {
		return nil
	}

	return AskNames(e, n.src.Name, n.source, n.check, func(e *et.Event) []*dbt.Entity {
		for _, cred := range usable {
			if names, ok := n.names(e, fqdn.Name, cred); ok {
				return StoreFQDNsWithSource(e.Session, names, n.source, n.src.Name, n.src.Name+"-Names-Handler")
			}
		}
		return nil
	})
}

// names returns the names in scope the source gives with the credentials,
// and false when it did not answer them.
func (n *nameSearch) names(e *et.Event, domain string, cred *config.Credentials) ([]string, bool) {
	var names []string
	for page := 1; page <= max(1, n.src.Pages); page++ {
		found, more, err := n.page(e, domain, cred, page)
		if err != nil {
			e.Session.Log().Info("the data source gave no names", "domain", domain, "page", page, "error",
				err.Error(), slog.Group("plugin", "name", n.src.Name, "handler", n.src.Name+"-Names-Handler"))
			// what the pages before it gave counts
			return names, page > 1
		}

		for _, f := range found {
			name := hostName(f)
			if _, conf := e.Session.Scope().IsAssetInScope(&oamdns.FQDN{Name: name}, 0); conf > 0 {
				names = append(names, name)
			}
		}
		if !more {
			break
		}
	}
	return names, true
}

func (n *nameSearch) page(e *et.Event, domain string, cred *config.Credentials, page int) ([]string, bool, error) {
	_ = WaitLimit(e.Session.Ctx(), n.rlimit)
	e.Session.NetSem().Acquire()
	defer e.Session.NetSem().Release()

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), time.Minute)
	defer cancel()
	resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, n.src.Request(domain, cred, page))
	switch {
	case err != nil:
		return nil, false, err
	case resp.StatusCode == http.StatusNotFound:
		// the source knows nothing of the domain
		return nil, false, nil
	case resp.StatusCode != http.StatusOK:
		return nil, false, errors.New("status " + resp.Status)
	}
	return n.src.Parse(domain, resp.Body)
}

// hostName returns the host of a name a source gave, which may be a URL,
// have a port, or start with a wildcard's asterisk.
func hostName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if _, rest, ok := strings.Cut(s, "://"); ok {
		s = rest
	}
	if i := strings.IndexAny(s, "/:?#"); i >= 0 {
		s = s[:i]
	}
	return strings.Trim(amassdns.RemoveAsteriskLabel(s), ".")
}
