// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	et "github.com/owasp-amass/amass/v6/engine/types"
	amassdb "github.com/owasp-amass/amass/v6/internal/db"
	"github.com/owasp-amass/amass/v6/internal/graph"
	amasshttp "github.com/owasp-amass/amass/v6/internal/net/http"
	"github.com/owasp-amass/amass/v6/internal/semantics"
	"github.com/owasp-amass/asset-db/repository/clean"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	"golang.org/x/net/publicsuffix"
)

// maxSigningCerts bounds the signing certificates kept from one federation
// metadata document (a key rollover lists two).
const maxSigningCerts = 4

// askedHosts counts, per session and registered domain, the names asked for
// their discovery document, and remembers the provider hosts already asked.
type askedHosts struct {
	mu        sync.Mutex
	counts    map[string]int
	providers map[string]bool
}

// take reports whether one more name of apex may be asked in the session
// (identity_providers.json max_hosts), and counts it.
func (a *askedHosts) take(session, apex string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.counts == nil {
		a.counts = make(map[string]int)
	}
	key := session + "|" + apex
	if a.counts[key] >= semantics.IdentityProviderCatalog().MaxHosts {
		return false
	}
	a.counts[key]++
	return true
}

// first reports whether provider host has not been asked in the session yet,
// and marks it asked.
func (a *askedHosts) first(session, host string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.providers == nil {
		a.providers = make(map[string]bool)
	}
	key := session + "|" + host
	if a.providers[key] {
		return false
	}
	a.providers[key] = true
	return true
}

// discover asks host for its OpenID Connect discovery document and records
// the issuer's host as the host the domain's users sign in at.
func (p *identity) discover(e *et.Event, host string) {
	body := p.get(e, "https://"+host+semantics.IdentityProviderCatalog().OIDCPath)
	if issuer := issuerHost(body); issuer != "" && issuer != host {
		p.signsInAt(e, e.Entity, issuer)
	}
}

// signsInAt records idp as the host from's users sign in at. What the host
// says about its identity system is read in the derive phase (providers).
func (p *identity) signsInAt(e *et.Event, from *dbt.Entity, idp string) {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 10*time.Second)
	defer cancel()
	if ent := support.LinkAsset(ctx, e.Session, from, "identity_provider", &oamdns.FQDN{Name: idp},
		p.source); ent == nil {
		return
	}

	prov, _ := semantics.IdentityProviderFor(idp)
	e.Session.Log().Info("identity provider found", "from", from.Asset.Key(), "host", idp,
		"provider", prov.Name, slog.Group("plugin", "name", p.name, "handler", p.name+"-Handler"))
}

// providers reads, once per session and provider host, what the hosts an
// identity host's users sign in at (identity_provider, recorded by
// Microsoft-Identity and Identity) say about its identity system: the
// Identity plugin reads the signing certificates of the organization's own
// federation servers, and the Okta plugin an Okta tenant's organization
// identifier.
func (p *identity) providers(e *et.Event) error {
	if _, _, ok := identityHost(e); !ok || (p.kind == kindDiscovery && !e.Session.Config().Active) {
		return nil
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 10*time.Second)
	edges, err := e.Session.DB().OutgoingEdges(ctx, e.Entity, time.Time{}, "identity_provider")
	cancel()
	if err != nil {
		return nil
	}
	// read before the loop: what it does with each takes longer than a
	// read may
	ctx, cancel = context.WithTimeout(e.Session.Ctx(), 10*time.Second)
	ends := amassdb.EdgeEnds(ctx, e.Session.DB(), edges, false)
	cancel()
	for _, edge := range edges {
		ent := ends[edge.ToEntity.ID]
		if ent == nil {
			continue
		}
		fqdn, ok := ent.Asset.(*oamdns.FQDN)
		if !ok {
			continue
		}
		idp := strings.ToLower(fqdn.Name)

		prov, hosted := semantics.IdentityProviderFor(idp)
		switch {
		case p.kind == kindOkta && hosted && prov.Name == "Okta" && prov.TenantPath != "":
			if p.asked.first(e.Session.ID().String(), idp) {
				p.tenantOf(e, e.Entity, prov, idp)
			}
		case p.kind == kindDiscovery && !hosted:
			if p.asked.first(e.Session.ID().String(), idp) {
				p.signingCerts(e, ent, idp)
			}
		}
	}
	return nil
}

// tenantOf asks a provider's tenant host for its organization identifier
// and records it as the identity tenant of from's registered domain.
func (p *identity) tenantOf(e *et.Event, from *dbt.Entity, prov semantics.IdentityProvider, idp string) {
	var meta struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(p.get(e, "https://"+idp+prov.TenantPath)), &meta); err != nil || meta.ID == "" {
		return
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 10*time.Second)
	defer cancel()
	domain := from
	if fqdn, ok := from.Asset.(*oamdns.FQDN); ok {
		if apex, err := publicsuffix.EffectiveTLDPlusOne(fqdn.Name); err == nil && apex != fqdn.Name {
			if domain, err = support.CreateAsset(ctx, e.Session, &oamdns.FQDN{Name: apex}, p.source); err != nil {
				return
			}
		}
	}
	_ = support.LinkAsset(ctx, e.Session, domain, graph.AccountIDLabel, &oamgen.Identifier{
		UniqueID: prov.TenantType + ":" + meta.ID, ID: meta.ID, Type: prov.TenantType,
	}, p.source)
}

// signingCerts reads the federation metadata of the organization's own
// sign-in host and records each certificate it names for signing tokens.
func (p *identity) signingCerts(e *et.Event, idpEnt *dbt.Entity, idp string) {
	body := p.get(e, "https://"+idp+semantics.IdentityProviderCatalog().FederationMetadataPath)
	certs := metadataSigningCerts(body)
	if len(certs) == 0 {
		return
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 10*time.Second)
	defer cancel()
	for _, c := range certs {
		_ = support.LinkAsset(ctx, e.Session, idpEnt, "signing_certificate", support.X509ToOAMTLSCertificate(c),
			p.source)
	}
}

// get returns the body of a successful GET of u, or "".
func (p *identity) get(e *et.Event, u string) string {
	body, _ := p.ask(e, u)
	return body
}

// ask is get that also says when the source did not answer: the request
// failed, or the source refused it or failed itself (429, or a 5xx
// status), and it is worth asking again later. Any other status is an
// answer: Microsoft answers 400 for a domain with no tenant, which has no
// body to read and is not an error.
func (p *identity) ask(e *et.Event, u string) (string, error) {
	client := e.Session.Clients().General
	if p.kind == kindDiscovery {
		// the organization's own hosts are asked, as an active probe
		client = support.ScopedRedirects(e.Session.Clients().Probe,
			func(host string) bool { return support.HostInScope(e, host) },
			func(host string) error { return support.PaceProbe(e, host) })
		host := support.URLHost(u, "https")
		// a probe goes to no host outside the footprint, whatever named
		// it: a sign-in host the expansion policy let through, or a
		// federation server a realm lookup points at
		if !support.HostInScope(e, host) {
			return "", nil
		}
		if err := support.PaceProbe(e, host); err != nil {
			return "", err
		}
	}
	_ = support.WaitLimit(e.Session.Ctx(), p.rlimit)

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 15*time.Second)
	defer cancel()
	resp, err := amasshttp.RequestWebPage(ctx, client, &amasshttp.Request{URL: u})
	switch {
	case err != nil:
		return "", err
	case resp == nil:
		return "", errors.New("no answer")
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= http.StatusInternalServerError:
		return "", fmt.Errorf("status %d", resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return "", nil
	}
	return resp.Body, nil
}

// issuerHost returns the host of a discovery document's issuer, or "".
func issuerHost(body string) string {
	var doc struct {
		Issuer string `json:"issuer"`
	}
	if body == "" || json.Unmarshal([]byte(body), &doc) != nil {
		return ""
	}
	return httpsHost(doc.Issuer)
}

// httpsHost returns the lower-cased host name of an https URL, without a
// trailing dot, or "" when the URL is not one or its host is no host name
// to store: an address, a single label, a name with an empty label or a
// character no host name has. The URL is what a tenant or an identity
// provider published, and its host is stored as a name.
func httpsHost(raw string) string {
	host := strings.TrimSuffix(support.URLHost(raw, "https"), ".")
	if !strings.Contains(host, ".") || clean.HostName(host) != "" {
		return ""
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return ""
	}
	return host
}

var (
	keyDescriptor = regexp.MustCompile(`(?is)<(?:\w+:)?KeyDescriptor\b([^>]*)>(.*?)</(?:\w+:)?KeyDescriptor>`)
	x509Element   = regexp.MustCompile(`(?is)<(?:\w+:)?X509Certificate>\s*([A-Za-z0-9+/=\s]+?)\s*</(?:\w+:)?X509Certificate>`)
	useEncryption = regexp.MustCompile(`(?i)\buse\s*=\s*["']encryption["']`)
)

// metadataSigningCerts returns the certificates a SAML or WS-Federation
// metadata document names for signing: those of key descriptors marked
// use="signing" or with no use (both), each once, at most maxSigningCerts.
func metadataSigningCerts(body string) []*x509.Certificate {
	seen := make(map[string]bool)
	var out []*x509.Certificate
	for _, kd := range keyDescriptor.FindAllStringSubmatch(body, -1) {
		if useEncryption.MatchString(kd[1]) {
			continue
		}
		for _, m := range x509Element.FindAllStringSubmatch(kd[2], -1) {
			der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(m[1]), ""))
			if err != nil || seen[string(der)] {
				continue
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				continue
			}
			seen[string(der)] = true
			if out = append(out, cert); len(out) == maxSigningCerts {
				return out
			}
		}
	}
	return out
}
