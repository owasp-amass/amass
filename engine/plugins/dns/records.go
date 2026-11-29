// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"context"

	"github.com/miekg/dns"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// storeRecordProperty stores a DNS record on the entity of its name as a
// dns_record property, with data as its rendered rdata.
func storeRecordProperty(ctx context.Context, sess et.Session, ent *dbt.Entity, record dns.RR, data string) error {
	_, err := sess.DB().CreateEntityProperty(ctx, ent, &oamdns.DNSRecordProperty{
		PropertyName: "dns_record",
		Header: oamdns.RRHeader{
			RRType: int(record.Header().Rrtype),
			Class:  int(record.Header().Class),
			TTL:    int(record.Header().Ttl),
		},
		Data: data,
	})
	return err
}
