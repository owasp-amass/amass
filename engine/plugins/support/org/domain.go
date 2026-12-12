// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package org

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdb "github.com/owasp-amass/amass/v5/internal/db"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// storedFQDN returns the stored name, or nil. A read must not create the
// name: nothing found it here, so the asset would carry no source. A name
// that is not stored has nothing related to it either.
func storedFQDN(ctx context.Context, sess et.Session, domain string) *dbt.Entity {
	ents, err := sess.DB().FindEntitiesByContent(ctx, oam.FQDN, time.Time{}, 1, dbt.ContentFilters{"name": domain})
	if err != nil || len(ents) != 1 {
		return nil
	}
	return ents[0]
}

// OrgForControlledDomain returns an existing Organization already linked to the
// domain as Organization --website--> URL --domain--> FQDN(domain), or nil when
// none is.
//
// Several organization-identity sources (Wikidata, the homepage schema.org
// markup, …) can independently recognize the same company behind one domain. The
// first to run creates the organization and the website chain; the others call
// this so they enrich that one organization instead of each creating a duplicate
// node. It only reduces duplicates — a true simultaneous race (both checking
// before either writes) still falls to the reviewed attribution/duplicates
// merge (ai-design-principles.md principle 10).
func OrgForControlledDomain(sess et.Session, domain string) *dbt.Entity {
	if domain == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(sess.Ctx(), 20*time.Second)
	defer cancel()

	fq := storedFQDN(ctx, sess, domain)
	if fq == nil {
		return nil
	}

	urlEdges, err := sess.DB().IncomingEdges(ctx, fq, time.Time{}, "domain")
	if err != nil {
		return nil
	}
	for _, urlent := range amassdb.EachEdgeEnd(ctx, sess.DB(), urlEdges, true) {
		orgEdges, err := sess.DB().IncomingEdges(ctx, urlent, time.Time{}, "website")
		if err != nil {
			continue
		}
		for _, orgent := range amassdb.EachEdgeEnd(ctx, sess.DB(), orgEdges, true) {
			if _, ok := orgent.Asset.(*oamorg.Organization); ok {
				return orgent
			}
		}
	}
	return nil
}

// LinkWebsite records an organization's website as Organization --website-->
// URL --domain--> FQDN, the chain OrgForControlledDomain reads back, with src
// as the source of the URL, the FQDN and both edges. host is the name the
// website is for. It reports whether the chain was stored.
func LinkWebsite(sess et.Session, orgent *dbt.Entity, rawURL, host string, src *et.Source) bool {
	return LinkWebsitePage(sess, orgent, rawURL, host, "", src)
}

// WebsitePageProperty is the property on an Organization --website--> URL
// edge that marks the URL as a page the organization lists rather than its
// home page, saying what the page is. The official-website signal counts
// only a home page; a marked page only corroborates.
const WebsitePageProperty = "website_page"

// LinkWebsitePage is LinkWebsite for a page that is not the organization's
// home page: page, when not empty, says what it is (an admissions office's
// page) and is stored on the website edge as WebsitePageProperty.
func LinkWebsitePage(sess et.Session, orgent *dbt.Entity, rawURL, host, page string, src *et.Source) bool {
	u := support.RawURLToOAM(rawURL)
	host = strings.ToLower(strings.TrimSpace(host))
	if u == nil || host == "" {
		return false
	}

	ctx, cancel := context.WithTimeout(sess.Ctx(), 30*time.Second)
	defer cancel()

	urlent, err := support.CreateAsset(ctx, sess, u, src)
	if err != nil || urlent == nil {
		return false
	}
	edge, err := support.Relate(ctx, sess, orgent, &oamgen.SimpleRelation{Name: "website"}, urlent, src)
	if err != nil {
		return false
	}
	if page != "" {
		support.AddEdgeProperty(ctx, sess, edge, WebsitePageProperty, page, src)
	}

	fq, err := support.CreateAsset(ctx, sess, &oamdns.FQDN{Name: host}, src)
	if err != nil || fq == nil {
		return false
	}
	_, err = support.Relate(ctx, sess, urlent, &oamgen.SimpleRelation{Name: "domain"}, fq, src)
	return err == nil
}

// registrantOrgNamed returns the Organization the domain's own registration
// names as its registrant, FQDN --registration--> DomainRecord
// --registrant_contact--> ContactRecord --organization--> Organization, when
// it is known by one of names exactly. The domain's registration naming an
// organization of the same name is evidence that both sources mean it; a
// registrant known by another name, such as a privacy service, is not
// reused.
func registrantOrgNamed(sess et.Session, domain string, names ...string) *dbt.Entity {
	var want []string
	for _, n := range names {
		if n = strings.TrimSpace(n); n != "" {
			want = append(want, n)
		}
	}
	if domain == "" || len(want) == 0 {
		return nil
	}

	ctx, cancel := context.WithTimeout(sess.Ctx(), 20*time.Second)
	defer cancel()

	fq := storedFQDN(ctx, sess, domain)
	if fq == nil {
		return nil
	}

	for _, dr := range outgoing(ctx, sess, fq, "registration") {
		for _, cr := range outgoing(ctx, sess, dr, "registrant_contact") {
			for _, orgent := range outgoing(ctx, sess, cr, "organization") {
				if _, ok := orgent.Asset.(*oamorg.Organization); !ok {
					continue
				}
				if exact, _, _ := NameMatch(sess, orgent, want); len(exact) > 0 {
					return orgent
				}
			}
		}
	}

	return nil
}

// outgoing returns the entities ent's relations labeled label lead to.
func outgoing(ctx context.Context, sess et.Session, ent *dbt.Entity, label string) []*dbt.Entity {
	edges, err := sess.DB().OutgoingEdges(ctx, ent, time.Time{}, label)
	if err != nil {
		return nil
	}

	var out []*dbt.Entity
	for _, to := range amassdb.EachEdgeEnd(ctx, sess.DB(), edges, false) {
		out = append(out, to)
	}

	return out
}

// DomainIdentity is the organization a source names as a registered domain's
// owner: Wikidata by the entity whose official website is the domain, a site
// by the schema.org markup on its own homepage.
type DomainIdentity struct {
	Name      string
	LegalName string
	Country   string // ISO 3166-1 alpha-2, or a country name
	LEI       string // the Legal Entity Identifier, an exact key GLEIF enriches from
	Website   string // the website the source matched; the domain's homepage when empty
}

// BestName is the name the organization is stored under: its legal name when
// known, else its name.
func (d DomainIdentity) BestName() string {
	if n := strings.TrimSpace(d.LegalName); n != "" {
		return n
	}
	return strings.TrimSpace(d.Name)
}

// StoreDomainIdentity records the organization a source names for a domain and
// dispatches it. An organization another source already tied to the domain is
// reused, with src added as a source and its jurisdiction filled when unset,
// rather than duplicated; otherwise the organization is created and linked to
// the domain through its website. An LEI is linked and dispatched. It returns
// the organization, or nil when none was stored.
func StoreDomainIdentity(e *et.Event, domain string, id DomainIdentity, src *et.Source) *dbt.Entity {
	if id.BestName() == "" {
		return nil
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()

	orgent := OrgForControlledDomain(e.Session, domain)
	linked := orgent != nil
	if orgent == nil {
		orgent = registrantOrgNamed(e.Session, domain, id.Name, id.LegalName)
	}
	if orgent == nil {
		var err error
		orgent, err = CreateOrgAsset(e.Session, nil, nil, &oamorg.Organization{
			Name:         id.BestName(),
			LegalName:    id.LegalName,
			Jurisdiction: id.Country,
		}, src)
		if err != nil || orgent == nil {
			return nil
		}

		website := id.Website
		if website == "" {
			website = "https://" + domain
		}
		LinkWebsite(e.Session, orgent, website, domain, src)
	} else {
		if !linked {
			// the website chain lets later sources find it directly
			website := id.Website
			if website == "" {
				website = "https://" + domain
			}
			LinkWebsite(e.Session, orgent, website, domain, src)
		}

		support.AddSource(ctx, e.Session, orgent, src)
		if o := orgent.Asset.(*oamorg.Organization); id.Country != "" && o.Jurisdiction == "" {
			o.Jurisdiction = id.Country
			_, err := e.Session.DB().CreateEntity(ctx, orgent)
			support.WriteFailed(e.Session, "asset", err)
		}
	}

	if id.LEI != "" {
		lei := &oamgen.Identifier{
			UniqueID: fmt.Sprintf("%s:%s", oamgen.LEICode, id.LEI),
			ID:       id.LEI,
			Type:     oamgen.LEICode,
		}
		if ident, err := support.CreateAsset(ctx, e.Session, lei, src); err == nil && ident != nil {
			_, _ = support.Relate(ctx, e.Session, orgent, &oamgen.SimpleRelation{Name: "id"}, ident, src)
			_ = e.Dispatcher.DispatchEvent(&et.Event{Name: lei.UniqueID, Entity: ident, Session: e.Session})
		}
	}

	DispatchOrg(e, orgent)
	return orgent
}
