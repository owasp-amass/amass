// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"context"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
)

// Bounds of an SPF include tree walk. RFC 7208 (section 4.6.4) lets one check
// evaluate at most 10 DNS-lookup terms, so a deeper or larger tree is already
// broken; the walk goes a little beyond, so that is visible in what is stored.
const (
	spfTreeMaxDepth = 10
	spfTreeMaxNodes = 30
)

// spfWalk stores an SPF record's include tree as it was found: each domain an
// include: or redirect= names gets its SPF record, as a TXT record property,
// and its own spf_authorizes edges to the domains and address ranges it names.
// A domain the plugin read within the TTL is not read again: its part of the
// tree is already stored, and providers' records are shared by many domains.
type spfWalk struct {
	d      *dnsSubs
	e      *et.Event
	seen   map[string]bool
	budget int
}

// record stores what one SPF record authorizes, from the entity of the name
// publishing it, and follows its includes.
func (w *spfWalk) record(from *dbt.Entity, txt string, depth int) {
	for _, p := range spfAuthorizedRanges(txt) {
		w.d.storeSPFRange(w.e, from, p)
	}
	for _, domain := range spfAuthorizedDomains(txt) {
		// an account the domain's own record includes, not one an included
		// provider's record does
		if depth == 0 {
			linkServiceAccount(w.e, from, semantics.DNSAccountSPFInclude, domain, w.d.plugin.source, w.d.plugin.name)
		}
		to, fresh := w.d.storeMailPolicyEdge(w.e, from, domain, relSPFAuthorizes)
		if to == nil || !fresh || w.seen[domain] || depth+1 >= spfTreeMaxDepth || w.budget <= 0 {
			continue
		}
		w.seen[domain] = true
		w.budget--
		w.include(to, domain, depth+1)
	}
}

// include reads and stores the SPF record of an included domain, and walks it.
func (w *spfWalk) include(ent *dbt.Entity, domain string, depth int) {
	// a name taken from a record is real even in a zone that wildcards
	rr, err := support.PerformQueryNoWildcard(w.e.Session.Ctx(), domain, dns.TypeTXT)
	if err != nil {
		return
	}
	for _, r := range rr {
		t, ok := r.(*dns.TXT)
		if !ok {
			continue
		}
		data := txtData(t)
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(data)), "v=spf1") {
			continue
		}
		ctx, cancel := context.WithTimeout(w.e.Session.Ctx(), 5*time.Second)
		err := storeRecordProperty(ctx, w.e.Session, ent, r, data, w.d.plugin.source)
		cancel()
		if err == nil {
			w.record(ent, data, depth)
		}
	}
}
