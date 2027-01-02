// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"context"

	"github.com/miekg/dns"
	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	et "github.com/owasp-amass/amass/v6/engine/types"
	"github.com/owasp-amass/amass/v6/internal/graph"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// storeRecordProperty stores a DNS record on the entity of its name as a
// dns_record property, with data as its rendered rdata.
func storeRecordProperty(ctx context.Context, sess et.Session, ent *dbt.Entity, record dns.RR, data string,
	src *et.Source) error {
	_, err := sess.DB().CreateEntityProperty(ctx, ent, &oamdns.DNSRecordProperty{
		PropertyName: "dns_record",
		Header: oamdns.RRHeader{
			RRType: int(record.Header().Rrtype),
			Class:  int(record.Header().Class),
			TTL:    int(record.Header().Ttl),
		},
		Data:       data,
		DataSource: support.SourceName(src),
	})
	if err != nil {
		return err
	}
	storeNormalized(ctx, sess, ent, record.Header().Rrtype, data, src)
	return nil
}

// storeNormalized stores beside a record the part of it the lenses compare
// by exact value: a CAA record's account URI and the digest of a DKIM key
// (graph.CAAAccountProperty, graph.DKIMKeyProperty).
func storeNormalized(ctx context.Context, sess et.Session, ent *dbt.Entity, rrType uint16, data string,
	src *et.Source) {
	switch rrType {
	case dns.TypeCAA:
		support.AddProperty(ctx, sess, ent, graph.CAAAccountProperty, graph.CAAAccountURI(data), src)
	case dns.TypeTXT:
		if key := graph.DKIMPublicKey(data); len(key) >= graph.MinDKIMKey {
			support.AddProperty(ctx, sess, ent, graph.DKIMKeyProperty, graph.DKIMKeyDigest(key), src)
		}
	}
}
