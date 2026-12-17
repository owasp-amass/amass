// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

// What ties the organization's own domains to it (RelatedDomainsReport
// OwnTie). None is one stored relation: OwnTieHops names the stored
// relations each stands for.
const (
	// OwnTieNamed: the caller named them, as a session's scope does.
	OwnTieNamed = "in scope"
	// OwnTieRegistrant: their registration names the organization.
	OwnTieRegistrant = "registrant"
	// OwnTieWebsite: they are the organization's official websites'
	// domains, no registration naming it.
	OwnTieWebsite = "website"
)

// OwnTieHops names the stored relations an own-domain tie stands for.
var OwnTieHops = map[string]string{
	OwnTieNamed: "none: the domain was named as in scope",
	OwnTieRegistrant: "FQDN --registration--> DomainRecord --registrant_contact--> ContactRecord " +
		"--organization--> Organization",
	OwnTieWebsite: "Organization --website--> URL --domain--> FQDN",
}
