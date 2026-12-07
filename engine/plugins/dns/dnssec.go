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
	dbt "github.com/owasp-amass/asset-db/types"
)

// PropDNSSECDelegation on an apex records what its parent zone answered when
// asked for the apex's DS records: dnssecSigned when it published some (the
// zone is signed with DNSSEC and its delegation is secure), dnssecUnsigned
// when it answered that there are none.
const (
	PropDNSSECDelegation = "dnssec_delegation"
	dnssecSigned         = "signed"
	dnssecUnsigned       = "unsigned"
)

// queryDS asks for the apex's DS records (RFC 4034 section 5), stores each as
// a DNS record property, and records whether the delegation is signed. A
// failed query records nothing.
func (d *dnsSubs) queryDS(e *et.Event, apex *dbt.Entity, name string) {
	if apex == nil {
		return
	}

	rr, err := support.PerformQueryNoWildcard(e.Session.Ctx(), name, dns.TypeDS)
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()

	switch {
	case err == nil && len(rr) > 0:
		for _, record := range rr {
			ds, ok := record.(*dns.DS)
			if !ok {
				continue
			}
			if err := storeRecordProperty(ctx, e.Session, apex, record, dsData(ds), d.plugin.source); err != nil {
				e.Session.Log().Error("failed to store the DS record", "fqdn", name, "error", err.Error(),
					slog.Group("plugin", "name", d.plugin.name, "handler", d.name))
			}
		}
		support.AddProperty(ctx, e.Session, apex, PropDNSSECDelegation, dnssecSigned, d.plugin.source)
	case err == support.ErrNameDoesNotExist || err == support.ErrNoRecordOfThisType:
		support.AddProperty(ctx, e.Session, apex, PropDNSSECDelegation, dnssecUnsigned, d.plugin.source)
	}
}

// dsData renders a DS record's rdata as `<key tag> <algorithm> <digest type>
// <digest>`, such as `2371 13 2 1F987C...`.
func dsData(ds *dns.DS) string {
	return fmt.Sprintf("%d %d %d %s", ds.KeyTag, ds.Algorithm, ds.DigestType, strings.ToUpper(ds.Digest))
}
