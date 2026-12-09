// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
)

// linkServiceAccount links the registered domain of the name whose record
// holds value to the customer account at a mail or DMARC service the value
// names (semantics.DNSAccount), as an Identifier (graph.AccountIDLabel): a
// CNAME target, a domain its SPF record includes, or its DMARC record's
// reporting mailbox. The account is the domain's, wherever in its zone the
// record is, so the link is from the registered domain.
func linkServiceAccount(e *et.Event, from *dbt.Entity, record, value string, src *et.Source, plugin string) {
	idType, account, ok := semantics.DNSAccount(record, value)
	if !ok || from == nil {
		return
	}
	fq, ok := from.Asset.(*oamdns.FQDN)
	if !ok {
		return
	}
	apexName := graph.RegisteredDomain(strings.ToLower(fq.Name))
	if apexName == "" {
		return
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 10*time.Second)
	defer cancel()
	apex := from
	if !strings.EqualFold(fq.Name, apexName) {
		a, err := support.CreateAsset(ctx, e.Session, &oamdns.FQDN{Name: apexName}, src)
		if err != nil || a == nil {
			return
		}
		apex = a
	}
	if support.LinkAsset(ctx, e.Session, apex, graph.AccountIDLabel, &oamgen.Identifier{
		UniqueID: idType + ":" + account, ID: account, Type: idType,
	}, src) != nil {
		e.Session.Log().Info("service account found in DNS", "domain", apexName, "account", account,
			"record", record, slog.Group("plugin", "name", plugin))
	}
}
