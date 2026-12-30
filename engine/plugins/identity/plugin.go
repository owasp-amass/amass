// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package identity maps a registered domain's identity fabric from passive,
// provider-side probes — no packets to the target's own infrastructure. It
// resolves the Microsoft Entra (Azure AD) tenant behind a domain: the tenant
// GUID, and whether the namespace is Managed or Federated. Two domains on
// one tenant are tied by that Identifier. Microsoft no longer lists a
// tenant's other domains to an outside caller (Exchange Online's
// GetFederationInformation answers with the asked domain alone since 2025,
// Microsoft 365 message center MC1081538), so that lookup is gone.
//
// It also finds the host the domain's users sign in at: a federated tenant's
// AuthURL, and the issuer of the OpenID Connect discovery document of the
// registered domain and of its sign-in names (discovery.go). A provider's
// tenant host gives the provider's organization identifier where it
// publishes one (Okta); the organization's own federation server gives the
// certificates that sign its tokens.
//
// Each data source is its own plugin: Microsoft-Identity asks Microsoft
// (the tenant and realm), Identity asks the organization's own
// hosts (discovery documents and federation metadata), and Okta asks Okta
// for a tenant's organization identifier.
//
// The active pre-auth user-enumeration oracle is deliberately excluded — it
// is credential-attack preparation, not evidence collection.
package identity

import (
	"context"
	"html"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	et "github.com/owasp-amass/amass/v6/engine/types"
	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	"golang.org/x/net/publicsuffix"
	"golang.org/x/time/rate"
)

// identity is one of the identity plugins, by the data source it asks.
type identity struct {
	name   string
	kind   string // microsoft, discovery or okta
	log    *slog.Logger
	rlimit *rate.Limiter
	source *et.Source
	asked  askedHosts
}

// The identity plugins' kinds.
const (
	kindMicrosoft = "microsoft"
	kindDiscovery = "discovery"
	kindOkta      = "okta"
)

// NewMicrosoftIdentity asks Microsoft about each in-scope registered domain:
// its Entra tenant, its realm (managed or federated, the brand and the host
// its users sign in at) and the domains that share its tenant.
func NewMicrosoftIdentity() et.Plugin { return newIdentity("Microsoft-Identity", kindMicrosoft) }

// NewIdentity asks the organization's own hosts: each in-scope registered
// domain's and sign-in name's OpenID Connect discovery document, and the
// federation metadata of the organization's own sign-in hosts. It works in
// active runs only.
func NewIdentity() et.Plugin { return newIdentity("Identity", kindDiscovery) }

// NewOkta asks Okta for the organization identifier of an Okta tenant the
// organization signs in at.
func NewOkta() et.Plugin { return newIdentity("Okta", kindOkta) }

func newIdentity(name, kind string) *identity {
	return &identity{
		name:   name,
		kind:   kind,
		rlimit: rate.NewLimiter(rate.Every(2*time.Second), 1),
		source: &et.Source{Name: name, Confidence: 100},
	}
}

func (p *identity) Name() string { return p.name }

func (p *identity) Start(r et.Registry) error {
	p.log = r.Log().WithGroup("plugin").With("name", p.name)

	// Microsoft and the discovery documents run with the probes; the
	// provider hosts they record are read afterwards (federation metadata,
	// Okta's tenant), in the derive phase.
	handlers := []*et.Handler{{
		Plugin:       p,
		Name:         p.name + "-Handler",
		Position:     41,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.Identifier), string(oam.FQDN)},
		EventType:    oam.FQDN,
		Callback:     p.check,
	}}
	switch p.kind {
	case kindOkta:
		handlers[0].Position, handlers[0].Callback = 50, p.providers
	case kindDiscovery:
		handlers = append(handlers, &et.Handler{
			Plugin:       p,
			Name:         p.name + "-Provider-Handler",
			Position:     50,
			MaxInstances: support.MinHandlerInstances,
			Transforms:   []string{string(oam.TLSCertificate)},
			EventType:    oam.FQDN,
			Callback:     p.providers,
		})
	}
	for _, h := range handlers {
		if err := r.RegisterHandler(h); err != nil {
			return err
		}
	}

	p.log.Info("Plugin started")
	return nil
}

func (p *identity) Stop() { p.log.Info("Plugin stopped") }

// identityHost returns an FQDN event's host and registered domain when the
// host is the registered domain or one of its sign-in names (login, sso…),
// the names identity is asked about.
func identityHost(e *et.Event) (host, apex string, ok bool) {
	fqdn, isFQDN := e.Entity.Asset.(*oamdns.FQDN)
	if !isFQDN {
		return "", "", false
	}
	host = strings.ToLower(fqdn.Name)
	apex, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil || (apex != host && !semantics.IsLoginLabel(strings.SplitN(host, ".", 2)[0])) {
		return "", "", false
	}
	return host, apex, true
}

func (p *identity) check(e *et.Event) error {
	if p.kind == kindDiscovery && !e.Session.Config().Active {
		return nil
	}
	// The identity tenant and federation trust belong to the registered
	// domain, not to each subdomain, so Microsoft is asked once per apex; the
	// apex and its sign-in names are asked for their discovery document.
	host, apex, ok := identityHost(e)
	if !ok || (p.kind == kindMicrosoft && apex != host) {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.FQDN), string(oam.Identifier), p.name)
	if err != nil {
		return err
	}
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, p.source, since) {
		return nil
	}

	switch {
	case p.kind == kindMicrosoft:
		if !p.microsoft(e, host) {
			// not marked as asked: Microsoft is asked about the domain again,
			// later in this session and by the next one
			support.RetryHandler(e, p.name, p.check)
			return nil
		}
	case p.asked.take(e.Session.ID().String(), apex):
		p.discover(e, host)
	}
	support.MarkAssetMonitored(e.Session, e.Entity, p.source)
	return nil
}

// microsoft resolves the domain's Entra tenant, its namespace, brand name
// and federation server. It reports whether Microsoft answered both
// lookups; one that did not is logged with the reason, and what the other
// answered is still stored.
func (p *identity) microsoft(e *et.Event, host string) bool {
	plugin := slog.Group("plugin", "name", p.name, "handler", p.name+"-Handler")
	tenant, terr := p.entraTenant(e, e.Entity, host)
	if terr != nil {
		e.Session.Log().Info("Entra tenant lookup failed", "domain", host, "error", terr.Error(), plugin)
	}
	r, rerr := p.userRealm(e, host)
	if rerr != nil {
		e.Session.Log().Info("sign-in realm lookup failed", "domain", host, "error", rerr.Error(), plugin)
	}
	if r.namespace != "" {
		owner := e.Entity
		if tenant != nil {
			owner = tenant
		}
		ctx, cancel := context.WithTimeout(e.Session.Ctx(), 10*time.Second)
		support.AddProperty(ctx, e.Session, owner, "namespace_type", r.namespace, p.source)
		if r.brand != "" {
			support.AddProperty(ctx, e.Session, owner, "federation_brand_name", r.brand, p.source)
		}
		cancel()
	}
	if r.authHost != "" {
		p.signsInAt(e, e.Entity, r.authHost)
	}
	return terr == nil && rerr == nil
}

var guidInIssuer = regexp.MustCompile(`(?i)"issuer"\s*:\s*"[^"]*?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})`)

// entraTenant fetches the domain's Entra OIDC metadata and, when the issuer
// carries a tenant GUID, records it as an Identifier the domain's identity
// tenant points at. Returns the Identifier entity, or nil for a domain with
// no tenant, and an error when Microsoft did not answer (ask).
func (p *identity) entraTenant(e *et.Event, apex *dbt.Entity, host string) (*dbt.Entity, error) {
	body, err := p.ask(e, "https://login.microsoftonline.com/"+host+"/.well-known/openid-configuration")
	if err != nil {
		return nil, err
	}
	guid := tenantID(body)
	if guid == "" {
		return nil, nil
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 10*time.Second)
	defer cancel()
	ident := support.LinkAsset(ctx, e.Session, apex, graph.AccountIDLabel, &oamgen.Identifier{
		UniqueID: oamgen.AzureTenantID + ":" + guid, ID: guid, Type: oamgen.AzureTenantID,
	}, p.source)
	if ident == nil {
		return nil, nil
	}
	e.Session.Log().Info("Entra tenant resolved", "domain", host, "tenant", guid,
		slog.Group("plugin", "name", p.name, "handler", p.name+"-Handler"))
	return ident, nil
}

// tenantID returns the Entra tenant GUID in the issuer of an OpenID
// configuration document, lower-cased, or "".
func tenantID(body string) string {
	if m := guidInIssuer.FindStringSubmatch(body); len(m) == 2 {
		return strings.ToLower(m[1])
	}
	return ""
}

var (
	nameSpaceType = regexp.MustCompile(`(?i)<NameSpaceType>\s*([A-Za-z]+)\s*</NameSpaceType>`)
	brandName     = regexp.MustCompile(`(?i)<FederationBrandName>\s*([^<]*?)\s*</FederationBrandName>`)
	authURL       = regexp.MustCompile(`(?i)<AuthURL>\s*([^<]*?)\s*</AuthURL>`)
)

// realm is what Microsoft's getuserrealm.srf says about a domain.
type realm struct {
	namespace string // "managed" or "federated"
	brand     string // the tenant's federation brand name
	authHost  string // a federated tenant's sign-in host
}

// userRealm reads the Microsoft getuserrealm.srf answer for the domain: its
// namespace, "managed" (auth terminates at Entra) or "federated" (routes to
// an upstream IdP), and for a federated tenant its brand name and sign-in
// host. A synthetic admin@ probe user is used; the probe hits Microsoft,
// never the target.
func (p *identity) userRealm(e *et.Event, host string) (realm, error) {
	body, err := p.ask(e, "https://login.microsoftonline.com/getuserrealm.srf?login=admin@"+host+"&xml=1")
	return parseRealm(body), err
}

// parseRealm reads a getuserrealm.srf answer. The brand name and sign-in host
// are kept only for a known namespace.
func parseRealm(body string) realm {
	r := realm{namespace: namespaceType(body)}
	if r.namespace == "" {
		return realm{}
	}
	if m := brandName.FindStringSubmatch(body); len(m) == 2 {
		r.brand = html.UnescapeString(m[1])
	}
	if m := authURL.FindStringSubmatch(body); len(m) == 2 {
		r.authHost = httpsHost(html.UnescapeString(m[1]))
	}
	return r
}

// namespaceType returns the NameSpaceType of a getuserrealm.srf answer,
// "managed" or "federated", or "" for Unknown or none.
func namespaceType(body string) string {
	m := nameSpaceType.FindStringSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	switch ns := strings.ToLower(m[1]); ns {
	case "managed", "federated":
		return ns
	default:
		return ""
	}
}
