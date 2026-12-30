// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/owasp-amass/amass/v6/config"
	"github.com/owasp-amass/amass/v6/engine/plugins/support/reversesearch"
	et "github.com/owasp-amass/amass/v6/engine/types"
	amasshttp "github.com/owasp-amass/amass/v6/internal/net/http"
	oam "github.com/owasp-amass/open-asset-model"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	"golang.org/x/time/rate"
)

// OriginSource describes one reverse-search source for NewOriginSearch: how it
// phrases a fingerprint query, the request it sends with one set of
// credentials, and how it reads the answer.
type OriginSource struct {
	// Name is the plugin, data source and provenance name.
	Name string
	// Query builds the source's query for a fingerprint, or ok=false when the
	// source cannot key on the fingerprint's id_type.
	Query func(idType, value string) (string, bool)
	// Request builds the search request for a query with one set of
	// credentials, or nil when the credentials lack what the source needs.
	Request func(query string, cred *config.Credentials) *amasshttp.Request
	// Parse reads the source's answer into origin hits.
	Parse func(data []byte) ([]reversesearch.Hit, error)
	// Credentials are the credential fields the source needs (apikey,
	// secret, username, password).
	Credentials []string
	// Names, when given, has the plugin also ask the source for the host
	// names below each domain in scope.
	Names *NameSource
	// Ports, when given, has the plugin also ask the source for the open
	// ports of each address the active probes are about to reach.
	Ports *PortSource
}

type originSearch struct {
	names  *nameSearch
	ports  *portSearch
	src    OriginSource
	log    *slog.Logger
	rlimit *rate.Limiter
	source *et.Source
}

// NewOriginSearch returns a reverse-search plugin for src. On a fingerprint
// Identifier carried by an in-scope host it asks the source which other hosts
// serve the same value, and records each as an IPAddress with the source's
// provenance, enqueued for Amass's own service discovery to probe
// (StoreOriginIP). It runs only when the source's credentials are configured,
// at most once per fingerprint within the Identifier to IPAddress TTL.
func NewOriginSearch(src OriginSource) et.Plugin {
	o := &originSearch{
		src:    src,
		rlimit: rate.NewLimiter(rate.Every(time.Second), 2),
		source: &et.Source{Name: src.Name, Confidence: 70},
	}
	if src.Names != nil {
		o.names = newNameSearch(*src.Names)
	}
	if src.Ports != nil {
		o.ports = newPortSearch(src.Name, *src.Ports)
	}
	return o
}

func (o *originSearch) Name() string { return o.src.Name }

// CredentialFields names the credentials the data source needs.
func (o *originSearch) CredentialFields() []string { return o.src.Credentials }

func (o *originSearch) Start(r et.Registry) error {
	o.log = r.Log().WithGroup("plugin").With("name", o.src.Name)

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       o,
		Name:         o.src.Name + "-Handler",
		Position:     50,
		MaxInstances: MidHandlerInstances,
		Transforms:   []string{string(oam.IPAddress)},
		EventType:    oam.Identifier,
		Callback:     o.check,
	}); err != nil {
		return err
	}
	if o.names != nil {
		if err := o.names.register(r, o); err != nil {
			return err
		}
	}
	if o.ports != nil {
		if err := o.ports.register(r, o); err != nil {
			return err
		}
	}

	o.log.Info("Plugin started")
	return nil
}

func (o *originSearch) Stop() { o.log.Info("Plugin stopped") }

func (o *originSearch) check(e *et.Event) error {
	ident, ok := e.Entity.Asset.(*oamgen.Identifier)
	if !ok {
		return errors.New("failed to extract the Identifier asset")
	}

	query, ok := o.src.Query(ident.Type, ident.ID)
	if !ok {
		return nil
	}
	req := o.request(e.Session.Config(), query)
	if req == nil {
		return nil
	}

	since, err := TTLStartTime(e.Session.Config(), string(oam.Identifier), string(oam.IPAddress), o.src.Name)
	if err != nil {
		return err
	}
	if AssetMonitoredWithinTTL(e.Session, e.Entity, o.source, since) {
		return nil
	}

	for _, h := range o.search(e, req) {
		StoreOriginIP(e, o.source, h.IP)
	}
	MarkAssetMonitored(e.Session, e.Entity, o.source)
	return nil
}

// request returns the search request built with the first configured
// credentials, in account-name order, that the source can use.
func (o *originSearch) request(cfg *config.Config, query string) *amasshttp.Request {
	for _, cr := range configuredCredentials(cfg, o.src.Name) {
		if req := o.src.Request(query, cr); req != nil {
			return req
		}
	}
	return nil
}

// configuredCredentials returns the credentials configured for a data
// source, in account-name order.
func configuredCredentials(cfg *config.Config, source string) []*config.Credentials {
	ds := cfg.GetDataSourceConfig(source)
	if ds == nil {
		return nil
	}

	var creds []*config.Credentials
	for _, name := range slices.Sorted(maps.Keys(ds.Creds)) {
		if cr := ds.Creds[name]; cr != nil {
			creds = append(creds, cr)
		}
	}
	return creds
}

func (o *originSearch) search(e *et.Event, req *amasshttp.Request) []reversesearch.Hit {
	_ = WaitLimit(e.Session.Ctx(), o.rlimit)
	e.Session.NetSem().Acquire()
	defer e.Session.NetSem().Release()

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()

	resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, req)
	if err != nil || resp == nil || resp.StatusCode != http.StatusOK {
		return nil
	}
	hits, err := o.src.Parse([]byte(resp.Body))
	if err != nil {
		return nil
	}
	return hits
}

// StoreOriginIP records a reverse-search hit as an IPAddress with src
// provenance and enqueues it for Amass's own service discovery to probe. No
// Service or fingerprint edge is synthesized: a third-party report becomes an
// Amass observation only when a probe confirms it (ai-design-principles.md,
// principle 10). It reports whether the address was stored.
func StoreOriginIP(e *et.Event, src *et.Source, ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}

	ipa := &oamnet.IPAddress{Address: addr, Type: "IPv4"}
	if addr.Is6() {
		ipa.Type = "IPv6"
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 20*time.Second)
	defer cancel()

	ent, err := CreateAsset(ctx, e.Session, ipa, src)
	if err != nil || ent == nil {
		return false
	}

	_ = e.Session.Backlog().Enqueue(ent)

	return true
}
