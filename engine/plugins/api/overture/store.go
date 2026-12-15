// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package overture

import (
	"log/slog"
	"net"
	"net/url"
	"strings"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	orgsupport "github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// listedPage is what a place's website is stored as on the Organization
// --website--> URL edge: a page the place lists, which corroborates and is
// not taken for the organization's official website.
const listedPage = "website listed for the place in Overture Maps"

// maxWebsites bounds the websites stored for one place.
const maxWebsites = 5

// store records a place at the address: the Organization it names, tied to
// the address through a ContactRecord (orgsupport.OrgAtAddress), and the
// websites it lists.
func (p *plugin) store(e *et.Event, pl *place) {
	hosts := websites(pl.Websites)
	if len(hosts) == 0 {
		return
	}

	orgent := orgsupport.OrgAtAddress(e, e.Entity, &oamorg.Organization{Name: pl.Name}, placeURL(pl), p.source)
	if orgent == nil {
		return
	}

	for raw, host := range hosts {
		orgsupport.LinkWebsitePage(e.Session, orgent, raw, host, listedPage, p.source)
	}
	support.OrgEvidenceStored(e.Session, orgent)

	orgsupport.DispatchOrg(e, orgent)
	e.Session.Log().Info("place listed at the street address", "org", pl.Name, "websites", len(hosts),
		slog.Group("plugin", "name", p.name))
}

// placeURL names where the place's record was read: the release's file,
// with the place's ID as the fragment.
func placeURL(pl *place) string {
	return pl.File + "#id=" + url.QueryEscape(pl.ID)
}

// websites returns the place's websites worth weighing, by their host:
// HTTP(S) links whose host is not a shared platform (a social network, a
// code host), where a page names an account and not the place's own domain.
func websites(list []string) map[string]string {
	out := map[string]string{}
	for _, raw := range list {
		if len(out) >= maxWebsites {
			break
		}
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		if host == "" || !strings.Contains(host, ".") || net.ParseIP(host) != nil ||
			semantics.AccountPlatformHost(host) {
			continue
		}
		out[u.String()] = host
	}
	return out
}
