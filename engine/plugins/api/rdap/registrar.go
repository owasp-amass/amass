// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package rdap

import (
	"context"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/openrdap/rdap"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
)

// A registry that keeps no registrant (a thin registry, as those of .com
// and .net are) answers with the domain's dates, status and name servers,
// and a link to the RDAP server of the registrar, which holds the contacts.
// The RDAP client asks the registry alone, so the registrar is asked here.

// The registrar lookup's bounds: how long the request may take, and the
// most contacts taken from its answer.
const (
	registrarTimeout     = 30 * time.Second
	registrarMaxContacts = 8
)

// rdapMediaType is the media type of an RDAP answer, which a link to one
// carries.
const rdapMediaType = "application/rdap+json"

// registrarRoles are the contacts a registrar's answer completes a
// registry's with.
var registrarRoles = []string{"registrant", "administrative", "technical", "billing"}

// hasRole reports whether one of the entities has the role.
func hasRole(entities []rdap.Entity, role string) bool {
	return slices.ContainsFunc(entities, func(e rdap.Entity) bool { return slices.Contains(e.Roles, role) })
}

// registrarLink returns the URL of the registrar's answer about a domain
// that a registry's answer links to: the link with the relation "related"
// and the RDAP media type. The URL is text of the answer, so only an HTTPS
// one with a host and no credentials is taken.
func registrarLink(links []rdap.Link) *url.URL {
	for _, l := range links {
		if !strings.EqualFold(strings.TrimSpace(l.Rel), "related") ||
			!strings.EqualFold(strings.TrimSpace(l.Type), rdapMediaType) {
			continue
		}
		u, err := url.Parse(strings.TrimSpace(l.Href))
		if err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil {
			return u
		}
	}
	return nil
}

// addRegistrar completes a registry's answer that names no registrant with
// the contacts the registrar's server gives for the same domain. It makes
// one more request, to the registrar's URL in the answer, through the
// plugin's client: paced, with the server's certificate checked, and to
// public addresses only. An answer about another domain is not used. The
// contacts are added to record for the roles it lacks, so the record's
// detail handler stores them as it stores the registry's.
func (d *domain) addRegistrar(e *et.Event, name string, record *rdap.Domain) {
	if hasRole(record.Entities, "registrant") {
		return
	}
	u := registrarLink(record.Links)
	if u == nil {
		return
	}
	plugin := slog.Group("plugin", "name", d.plugin.name, "handler", d.name)

	_ = support.WaitLimit(e.Session.Ctx(), d.plugin.rlimit)
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), registrarTimeout)
	defer cancel()

	resp, err := d.plugin.client.Do(rdap.NewRawRequest(u).WithContext(ctx))
	if err != nil {
		e.Session.Log().Warn("registrar RDAP lookup failed", "domain", name, "server", u.Hostname(),
			"error", err.Error(), plugin)
		return
	}
	answer, ok := resp.Object.(*rdap.Domain)
	if !ok || !strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(answer.LDHName), "."), name) {
		e.Session.Log().Warn("registrar RDAP answer was not about the domain", "domain", name,
			"server", u.Hostname(), plugin)
		return
	}

	var added int
	for _, ent := range answer.Entities {
		if added >= registrarMaxContacts {
			break
		}
		if slices.ContainsFunc(registrarRoles, func(role string) bool {
			return slices.Contains(ent.Roles, role) && !hasRole(record.Entities, role)
		}) {
			record.Entities = append(record.Entities, ent)
			added++
		}
	}
	e.Session.Log().Info("registrar RDAP answer read", "domain", name, "server", u.Hostname(),
		"contacts", added, plugin)
}
