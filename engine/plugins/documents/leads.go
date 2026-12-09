// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package documents

import (
	"context"
	"log/slog"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	"github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	"github.com/owasp-amass/amass/v5/engine/plugins/support/product"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/docmeta"
	amassdns "github.com/owasp-amass/amass/v5/internal/net/dns"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamcon "github.com/owasp-amass/open-asset-model/contact"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	oampeop "github.com/owasp-amass/open-asset-model/people"
	oamurl "github.com/owasp-amass/open-asset-model/url"
)

// maxLeads caps the leads of one kind taken from one document, so a
// directory or a log dump cannot flood the session.
const maxLeads = 500

// leads tallies what a document contributed, for its log line.
type leads struct {
	people, orgs, products, accounts, names, urls, emails, addrs, phones int
	images, places, serials, urlLeads                                    int
}

// author is a person the document's metadata names, with the name parts a
// username is compared with.
type author struct {
	ent         *dbt.Entity
	first, last string
}

// metadataLeads stores what the document's metadata names as OAM assets
// linked from the File: the people who wrote or last edited it and the
// organization named as its company (author), and the software that made it
// (created_with). Each is dispatched as a lead. An author field that holds
// the computer's account name is returned among logins, for the account
// leads, and one that holds only initials names no one.
func (d *documents) metadataLeads(e *et.Event, fent *dbt.Entity, meta docmeta.Metadata,
	n *leads) (authors []author, logins []string) {
	rules := semantics.Documents()

	seen := map[string]bool{}
	for _, raw := range []string{meta.Author, meta.LastModifiedBy} {
		raw = docmeta.Unwrap(raw)
		if raw == "" || rules.IsPlaceholderAuthor(raw) || seen[strings.ToLower(raw)] {
			continue
		}
		seen[strings.ToLower(raw)] = true
		if login, ok := docmeta.LoginName(raw); ok {
			logins = append(logins, login)
			continue
		}
		if docmeta.Initials(raw) {
			continue
		}

		if pent, p := d.storeName(e, fent, raw, "author", []string{meta.Company}, n); pent != nil {
			authors = append(authors, author{ent: pent, first: p.FirstName, last: p.FamilyName})
		}
	}

	var vendors []string
	madeWith := map[string]bool{}
	for _, raw := range []string{meta.Creator, meta.Producer} {
		sw, version, ok := semantics.MatchDocumentSoftware(raw)
		if !ok || madeWith[sw.CPE+" "+version] {
			continue
		}
		madeWith[sw.CPE+" "+version] = true
		vendors = append(vendors, sw.Vendor)

		res, err := product.CreateProductAsset(e.Session, fent, rel("created_with"), product.Software{
			CPE:      sw.CPE,
			Name:     sw.Name,
			Vendor:   sw.Vendor,
			Category: sw.Category,
			Version:  version,
		}, d.source)
		if err != nil || res == nil {
			continue
		}
		n.products++
		for _, ent := range []*dbt.Entity{res.Product, res.Release, res.Manufacturer} {
			if ent != nil {
				d.dispatch(e, ent, ent.Asset.Key())
			}
		}
	}

	if company := strings.TrimSpace(meta.Company); companyNamesAuthor(rules, company, vendors) {
		if oent, err := org.CreateOrgAsset(e.Session, fent, rel("author"),
			&oamorg.Organization{Name: company}, d.source); err == nil && oent != nil {
			d.dispatch(e, oent, company)
			n.orgs++
		}
	}
	return authors, logins
}

// storeName stores what a name in one of the document's person fields names
// (support.NameKind), linked from the File by label: a Person, an
// Organization, or, when that is uncertain, the raw name kept on the File for
// a model or a person to decide. A role names no one. orgNames are the
// organization names the document gives. It returns the person stored.
func (d *documents) storeName(e *et.Event, fent *dbt.Entity, raw, label string, orgNames []string,
	n *leads) (*dbt.Entity, *oampeop.Person) {
	kind, why, p := support.NameKind(e.Session, raw, orgNames, nil)
	switch kind {
	case semantics.NameKindPerson:
		if pent, err := support.CreatePersonAsset(e.Session, fent, rel(label), p, d.source); err == nil &&
			pent != nil {
			d.dispatch(e, pent, p.FullName)
			n.people++
			return pent, p
		}
	case semantics.NameKindOrganization:
		if oent, err := org.CreateOrgAsset(e.Session, fent, rel(label), &oamorg.Organization{Name: raw},
			d.source); err == nil && oent != nil {
			d.dispatch(e, oent, raw)
			n.orgs++
		}
	case semantics.NameKindUncertain:
		ctx, cancel := context.WithTimeout(e.Session.Ctx(), 10*time.Second)
		defer cancel()
		support.KeepUncertainName(ctx, e.Session, fent, label, raw, why, d.source)
	}
	return nil, nil
}

// companyNamesAuthor reports whether a Company value names the author's
// organization: not empty, not a preset or default value, not a redaction
// placeholder, and not the vendor of the software that made the document
// (an unregistered copy of Office reports "Microsoft").
func companyNamesAuthor(rules semantics.DocumentRules, company string, vendors []string) bool {
	if company == "" || rules.IsPlaceholderCompany(company) || semantics.IsPlaceholderOrganization(company) {
		return false
	}

	brand := semantics.OrgNameKey(company)
	for _, v := range vendors {
		if vb := semantics.OrgNameKey(v); brand == vb || strings.HasPrefix(vb, brand+" ") {
			return false
		}
	}
	return true
}

// contentLeads reads the document's text and links and stores what they name
// as OAM assets linked from the File by contains: web URLs, host names,
// email addresses, IP addresses and phone numbers. In-scope URLs, names and
// addresses, every email address the scope accepts, and every phone number
// are dispatched as leads for the enumeration to validate; an out-of-scope
// URL or name is recorded as what the document references (a vendor, a
// partner) without being enumerated.
//
// The credentials the text discloses are recorded as it is read (a
// leaks.Recorder), linked from the File, their values sealed.
//
// It returns the usernames the text shows in home-directory paths, for the
// account leads. The text itself is not stored: the document model reads a
// document by fetching it again (internal/ai), so no copy of its content is
// kept in the Asset Database.
func (d *documents) contentLeads(e *et.Event, fent *dbt.Entity, u *oamurl.URL, dt semantics.DocumentType,
	data []byte, authors []author, n *leads) (usernames []string) {
	content, err := docmeta.ExtractContent(dt.Format, data)
	if err != nil {
		return nil
	}
	if read := d.scannedText(e, u, dt.Format, data, content.Text); read != "" {
		content.Text += "\n" + read
	}
	// the text is read once, here, so the credentials it discloses are
	// recorded now: linked from the File, the value sealed, never kept
	d.secrets.Record(e, fent, content.Text)

	body := content.Text + "\n" + strings.Join(content.Links, "\n")
	static := semantics.ArchiveURLs()

	hosts := map[string]bool{}
	var urls []*oamurl.URL
	seenURL := map[string]bool{}
	addURL := func(x *oamurl.URL) {
		if x == nil || x.Host == "" || seenURL[x.Raw] || len(urls) >= maxLeads || static.IsStaticPath(x.Path) {
			return
		}
		// a host must be an address or a real domain name: text broken across
		// lines leaves fragments ("http://www.oneon") that are neither
		if _, err := netip.ParseAddr(x.Host); err != nil && amassdns.HostName(x.Host) == "" {
			return
		}
		seenURL[x.Raw] = true
		urls = append(urls, x)
		hosts[strings.ToLower(x.Host)] = true
	}
	for _, link := range content.Links {
		// a link annotation can be a mailto: or tel: link, or cut from
		// broken markup
		addURL(support.WebURL(link))
	}
	// a URL written without a scheme ("portal.example.edu/login") is taken
	// only when in scope: out of scope, the relaxed pattern also matches
	// abbreviations, file names and noise ("k.bs"), so an out-of-scope URL
	// must be written as one (http:// or https://)
	explicit := map[string]bool{}
	for _, m := range explicitURLRe.FindAllString(content.Text, -1) {
		if x := support.RawURLToOAM(strings.TrimRight(m, ".,;:")); x != nil && x.Host != "" {
			explicit[strings.ToLower(x.Host)] = true
		}
	}
	for _, x := range support.ExtractURLsFromString(content.Text) {
		if explicit[strings.ToLower(x.Host)] || inScope(e, x.Host) {
			addURL(x)
		}
	}
	// every URL is stored and linked from the File, and at most
	// max_url_leads in-scope ones are leads: a catalog or a link list would
	// otherwise hand the run hundreds of pages
	urlLeadCap := semantics.Documents().MaxURLLeads
	for _, x := range urls {
		ent := d.linkAsset(e, fent, x)
		if ent == nil {
			continue
		}

		n.urls++
		if inScope(e, x.Host) && n.urlLeads < urlLeadCap {
			n.urlLeads++
			if _, isDoc := semantics.Documents().DocumentFor(x.Path); isDoc {
				d.ledFromDocument(e, ent.Asset.Key())
			}
			d.dispatch(e, ent, x.Raw)
		}
	}

	var emails []string
	for _, addr := range support.ExtractEmailsFromString(body) {
		if len(emails) >= maxLeads {
			break
		}
		emails = append(emails, addr)
		if _, domain, ok := strings.Cut(addr, "@"); ok {
			hosts[strings.ToLower(domain)] = true
		}
	}
	emailEnts := map[string]*dbt.Entity{}
	if ents := support.StoreEmailsWithSource(e.Session, emails, d.source, d.name, d.name+"-Handler"); len(ents) > 0 {
		for _, ent := range ents {
			d.contains(e, fent, ent)
			if id, ok := ent.Asset.(*oamgen.Identifier); ok {
				emailEnts[strings.ToLower(id.ID)] = ent
			}
		}
		n.emails += len(ents)
		// dispatches only the addresses the scope accepts
		support.ProcessEmailsWithSource(e, ents, d.source)
	}

	// a bare name is taken when it is in scope, or when it is the host of a
	// URL or email address above: a word that merely looks like a name
	// ("readme.md") is not a lead
	var names []string
	for _, m := range amassdns.AnySubdomainRegex().FindAllString(body, -1) {
		name := strings.ToLower(strings.Trim(m, "."))
		if hosts[name] || inScope(e, name) {
			if amassdns.HostName(name) != "" {
				hosts[name] = true
			}
		}
	}
	for name := range hosts {
		if amassdns.HostName(name) != "" && len(names) < maxLeads {
			names = append(names, name)
		}
	}
	for _, ent := range support.StoreFQDNsWithSource(e.Session, names, d.source, d.name, d.name+"-Handler") {
		d.contains(e, fent, ent)
		n.names++
		if fqdn, ok := ent.Asset.(*oamdns.FQDN); ok && inScope(e, fqdn.Name) {
			d.dispatch(e, ent, fqdn.Name)
		}
	}

	for _, addr := range ipAddresses(body) {
		ip := &oamnet.IPAddress{Address: addr, Type: "IPv4"}
		if addr.Is6() {
			ip.Type = "IPv6"
		}
		if ent := d.linkAsset(e, fent, ip); ent != nil {
			n.addrs++
			if _, conf := e.Session.Scope().IsAssetInScope(ip, 0); conf > 0 {
				d.dispatch(e, ent, addr.String())
			}
		}
	}

	phoneEnts := map[string]*dbt.Entity{}
	for _, ph := range phoneNumbers(body, regionOf(u.Host)) {
		if ent := d.linkAsset(e, fent, ph); ent != nil {
			n.phones++
			phoneEnts[ph.E164] = ent
			d.dispatch(e, ent, ph.E164)
		}
	}

	d.contactLeads(e, fent, content.Text, emailEnts, phoneEnts, regionOf(u.Host), n)
	d.authorMailboxes(e, authors, emailEnts)
	return docmeta.Usernames(content.Text)
}

// explicitURLRe finds URLs written with their web scheme.
var explicitURLRe = regexp.MustCompile(`(?i)\bhttps?://[^\s<>"'()\[\]{}]+`)

// ipv4Re finds dotted-quad IPv4 addresses.
var ipv4Re = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

// ipAddresses returns the globally routable IPv4 addresses in s. Private,
// loopback and other special-purpose addresses are left out: the same
// 10.0.0.1 appears in every organization's documents, so it would link
// unrelated targets to one asset. So is a dotted number that reads as a
// section or version number (sectionNumber), such as a handbook's 14.2.2.1.
func ipAddresses(s string) []netip.Addr {
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	outline := outlineNumbers(s)
	for _, loc := range ipv4Re.FindAllStringIndex(s, -1) {
		m := s[loc[0]:loc[1]]
		addr, err := netip.ParseAddr(m)
		if err != nil || seen[addr] || !addr.IsGlobalUnicast() || addr.IsPrivate() ||
			sectionNumber(s, loc[0], loc[1], outline) {
			continue
		}
		seen[addr] = true
		out = append(out, addr)
		if len(out) >= maxLeads {
			break
		}
	}
	return out
}

// shortDottedRe finds dotted numbers of two or three parts, such as the
// headings 14.2 and 14.2.2 an outline numbers its sections with.
var shortDottedRe = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){1,2}\b`)

// sectionLabelRe finds the word that labels a number as a section or a
// version, just before it: "Section 14.2.2.1", "§ 3.1.4.2", "v1.2.3.4".
var sectionLabelRe = regexp.MustCompile(`(?i)(?:\b(?:section|sec|sections|article|art|chapter|ch|clause|` +
	`paragraph|para|part|appendix|item|step|rule|version|ver|release|rev|v)\.?|§+)\s*$`)

// outlineNumbers returns the two- and three-part dotted numbers that stand
// alone in s (not part of a longer dotted number).
func outlineNumbers(s string) map[string]bool {
	out := map[string]bool{}
	for _, loc := range shortDottedRe.FindAllStringIndex(s, -1) {
		if !inLongerDotted(s, loc[0], loc[1]) {
			out[s[loc[0]:loc[1]]] = true
		}
	}
	return out
}

// inLongerDotted reports whether the dotted number at s[start:end] is part
// of a longer one: a dot and a digit right before or after it.
func inLongerDotted(s string, start, end int) bool {
	return (end+1 < len(s) && s[end] == '.' && isDigit(s[end+1])) ||
		(start >= 2 && s[start-1] == '.' && isDigit(s[start-2]))
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// sectionNumber reports whether the dotted quad at s[start:end] reads as a
// section or version number rather than an address: it is part of a longer
// dotted number (14.2.2.1.3), a word just before it labels it a section or
// a version, or the document also numbers a heading with its first three
// parts alone (14.2.2 beside 14.2.2.1), as an outline does.
func sectionNumber(s string, start, end int, outline map[string]bool) bool {
	if inLongerDotted(s, start, end) {
		return true
	}
	lead := s[max(0, start-16):start]
	if sectionLabelRe.MatchString(lead) {
		return true
	}
	m := s[start:end]
	prefix := m[:strings.LastIndexByte(m, '.')]
	return outline[prefix]
}

// phoneRe finds phone numbers written as phone numbers: an international
// number with a leading "+", or a North American number in its usual
// groupings. Bare digit runs (IDs, dates, amounts) are not taken.
var phoneRe = regexp.MustCompile(`\+\d{1,3}(?:[\s.-]?\(?\d{1,4}\)?){2,5}\d|` +
	`(?:\b1[\s.-])?\(?\b\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b`)

// phoneNumbers returns the valid phone numbers in s; a number without a
// country code is read in region.
func phoneNumbers(s, region string) []*oamcon.Phone {
	var out []*oamcon.Phone
	seen := map[string]bool{}
	for _, m := range phoneRe.FindAllString(s, -1) {
		r := region
		if strings.HasPrefix(m, "+") {
			r = ""
		}
		ph := support.PhoneToOAMPhone(m, "", r)
		if ph == nil || seen[ph.E164] {
			continue
		}
		seen[ph.E164] = true
		out = append(out, ph)
		if len(out) >= maxLeads {
			break
		}
	}
	return out
}

// regionOf is the region a document's national phone numbers are read in
// (docmeta.PhoneRegion).
func regionOf(host string) string { return docmeta.PhoneRegion(host) }

func rel(name string) oam.Relation { return &oamgen.SimpleRelation{Name: name} }

// linkAsset stores a, records the document as a source of it, and links the
// File to it by contains.
func (d *documents) linkAsset(e *et.Event, fent *dbt.Entity, a oam.Asset) *dbt.Entity {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 10*time.Second)
	defer cancel()

	ent, err := support.CreateAsset(ctx, e.Session, a, d.source)
	if err != nil || ent == nil {
		return nil
	}
	d.contains(e, fent, ent)
	return ent
}

// contains links the File to what it mentions.
func (d *documents) contains(e *et.Event, fent, ent *dbt.Entity) {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 10*time.Second)
	defer cancel()

	_, _ = support.Relate(ctx, e.Session, fent, rel("contains"), ent, d.source)
}

// dispatch hands an asset to the pipeline as a lead.
func (d *documents) dispatch(e *et.Event, ent *dbt.Entity, name string) {
	_ = e.Dispatcher.DispatchEvent(&et.Event{Name: name, Entity: ent, Session: e.Session})
}

// logLeads records what one document contributed.
func (d *documents) logLeads(e *et.Event, u *oamurl.URL, n leads) {
	e.Session.Log().Info("document leads", "url", u.Raw, "people", n.people, "organizations", n.orgs,
		"products", n.products, "accounts", n.accounts, "names", n.names, "urls", n.urls, "url_leads", n.urlLeads, "emails", n.emails, "addresses", n.addrs,
		"phones", n.phones, "images", n.images, "places", n.places, "serials", n.serials, slog.Group("plugin", "name", d.name, "handler", d.name+"-Handler"))
}
