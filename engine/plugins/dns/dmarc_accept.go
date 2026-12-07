// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/graph"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/general"
)

// dmarcReportLabels stand between a sender and a receiver in the name of
// the record by which the receiver accepts the sender's DMARC reports
// (RFC 7489 section 7.1): <sender>._report._dmarc.<receiver>.
const dmarcReportLabels = "._report._dmarc."

// wildcardSender is a made-up sender, asked for to tell a record published
// for one sender from a wildcard that accepts everyone. A variable so that
// tests can name it.
var wildcardSender = func() string {
	return fmt.Sprintf("amass-%x.invalid", time.Now().UnixNano())
}

// isDMARCRecord reports whether a record is a TXT record that begins a
// DMARC record.
func isDMARCRecord(r dns.RR) bool {
	t, ok := r.(*dns.TXT)
	return ok && strings.HasPrefix(strings.ToLower(strings.TrimSpace(txtData(t))), "v=dmarc1")
}

// dmarcAcceptance returns the DMARC records at name.
func dmarcAcceptance(ctx context.Context, name string) []dns.RR {
	rr, err := support.PerformQueryNoWildcard(ctx, name, dns.TypeTXT)
	if err != nil {
		return nil
	}

	var out []dns.RR
	for _, r := range rr {
		if isDMARCRecord(r) {
			out = append(out, r)
		}
	}
	return out
}

// confirmDMARCReports asks whether the receiver of a domain's DMARC reports
// accepts them, when the receiver is in scope and the domain is not: a
// domain can point its reports anywhere, and only the receiver's own zone
// says that they are wanted. The acceptance is stored as the receiver's
// record and, on the domain's apex, as the receiver's name
// (graph.DMARCAcceptedByProp). A wildcard, which accepts every sender, is
// not an acceptance of this one. to is the receiver's stored name.
func (d *dnsSubs) confirmDMARCReports(e *et.Event, apex, to *dbt.Entity, receiver string) {
	if apex == nil || to == nil {
		return
	}
	sender, ok := apex.Asset.(*oamdns.FQDN)
	if !ok || sender == nil {
		return
	}
	if _, conf := e.Session.Scope().IsAssetInScope(sender, 0); conf > 0 {
		return
	}
	if _, conf := e.Session.Scope().IsAssetInScope(&oamdns.FQDN{Name: receiver}, 0); conf == 0 {
		return
	}

	name := sender.Name + dmarcReportLabels + receiver
	rr := dmarcAcceptance(e.Session.Ctx(), name)
	if len(rr) == 0 {
		return
	}
	attrs := []any{"sender", sender.Name, "receiver", receiver,
		slog.Group("plugin", "name", d.plugin.name, "handler", d.name)}
	if len(dmarcAcceptance(e.Session.Ctx(), wildcardSender()+dmarcReportLabels+receiver)) > 0 {
		e.Session.Log().Info("DMARC reports accepted by a wildcard, which confirms no sender", attrs...)
		return
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 10*time.Second)
	defer cancel()

	fqdn, err := support.CreateAsset(ctx, e.Session, &oamdns.FQDN{Name: name}, d.plugin.txt.source)
	if err != nil || fqdn == nil {
		return
	}
	d.plugin.txt.store(e, fqdn, rr)
	support.MarkAssetMonitored(e.Session, fqdn, d.plugin.txt.source)
	_, _ = support.Relate(ctx, e.Session, to, &general.SimpleRelation{Name: "node"}, fqdn, d.plugin.source)
	support.AddProperty(ctx, e.Session, apex, graph.DMARCAcceptedByProp, receiver, d.plugin.txt.source)
	e.Session.Log().Info("DMARC reports accepted by the receiving domain", attrs...)
}
