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
	oamgen "github.com/owasp-amass/open-asset-model/general"
)

// queryCAA asks for the apex's CAA records and stores each as a DNS record
// property. CAA lists the certificate authorities allowed to issue for the
// domain, so the certificates lens can report which CAs may issue and flag a
// domain that authorizes any CA (no CAA policy). An issue or issuewild
// record that binds issuance to one ACME account (RFC 8657 accounturi) also
// links the apex to that account (graph.AccountIDLabel, an Identifier of
// type graph.ACMEAccountType):
// domains naming one account have their certificates issued to one
// operator.
func (d *dnsSubs) queryCAA(e *et.Event, apex *dbt.Entity, name string) {
	if apex == nil {
		return
	}

	rr, err := support.PerformQuery(e.Session.Ctx(), name, dns.TypeCAA)
	if err != nil || len(rr) == 0 {
		return
	}
	d.storeCAA(e, apex, name, rr)
}

func (d *dnsSubs) storeCAA(e *et.Event, apex *dbt.Entity, name string, rr []dns.RR) {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()

	for _, record := range rr {
		caa, ok := record.(*dns.CAA)
		if !ok {
			continue
		}

		if err := storeRecordProperty(ctx, e.Session, apex, record, caaData(caa), d.plugin.source); err != nil {
			e.Session.Log().Error("failed to store the CAA record", "fqdn", name, "error", err.Error(),
				slog.Group("plugin", "name", d.plugin.name, "handler", d.name))
		} else {
			e.Session.Log().Info("CAA record discovered", "fqdn", name, "caa", caaData(caa),
				slog.Group("plugin", "name", d.plugin.name, "handler", d.name))
		}
		if uri := caaAccountURI(caa); uri != "" {
			support.LinkAsset(ctx, e.Session, apex, graph.AccountIDLabel, &oamgen.Identifier{
				UniqueID: graph.ACMEAccountType + ":" + uri, ID: uri, Type: graph.ACMEAccountType,
			}, d.plugin.source)
		}
	}
}

// caaAccountURI returns the ACME account an issue or issuewild record binds
// issuance to (its accounturi parameter, RFC 8657), or "".
func caaAccountURI(caa *dns.CAA) string {
	if caa.Tag != "issue" && caa.Tag != "issuewild" {
		return ""
	}
	params := strings.Split(caa.Value, ";")
	for _, p := range params[1:] {
		key, value, ok := strings.Cut(strings.TrimSpace(p), "=")
		if ok && strings.EqualFold(strings.TrimSpace(key), "accounturi") {
			if v := strings.TrimSpace(value); strings.HasPrefix(v, "https://") {
				return v
			}
		}
	}
	return ""
}

// caaData renders a CAA record's rdata as `<flags> <tag> "<value>"`, such as
// `0 issue "letsencrypt.org"`.
func caaData(caa *dns.CAA) string {
	return fmt.Sprintf("%d %s %q", caa.Flag, caa.Tag, caa.Value)
}
