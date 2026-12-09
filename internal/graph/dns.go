// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"context"
	"encoding/json"
	"strings"
)

const (
	// DNSRecordProperty is the property name of stored DNS records.
	DNSRecordProperty = "dns_record"
)

// The account identifiers a domain publishes, each stored as an Identifier
// the domain links to (FQDN --account_id--> Identifier), told apart by its
// type: a site-verification record's token, the ACME account a CAA record
// binds issuance to, the customer accounts at mail and DMARC services its
// CNAME, SPF and DMARC records name (semantics.DNSAccount), and its identity
// tenant (semantics.IdentityTenantTypes). LegacyIdentityTenantLabel is the
// relation an identity tenant was stored under before; it is still read.
const (
	AccountIDLabel            = "account_id"
	LegacyIdentityTenantLabel = "identity_tenant"
	VerificationTokenType     = "domain_verification"
	ACMEAccountType           = "acme_account"
)

const (
	RRTypeTXT = 16
	RRTypeDS  = 43
	RRTypeCAA = 257
)

// TXTValues returns the TXT record values stored for an asset.
func TXTValues(ctx context.Context, graph Graph, id string) ([]string, error) {
	values, err := recordValues(ctx, graph, id, RRTypeTXT)
	for i, v := range values {
		values[i] = strings.Trim(v, `"`)
	}
	return values, err
}

// CAAValues returns the CAA record rdata strings stored for an asset, each
// rendered as `<flags> <tag> "<value>"`, such as `0 issue "letsencrypt.org"`.
func CAAValues(ctx context.Context, graph Graph, id string) ([]string, error) {
	return recordValues(ctx, graph, id, RRTypeCAA)
}

func recordValues(ctx context.Context, graph Graph, id string, rrType int) ([]string, error) {
	evidence, err := graph.Evidence(ctx, id, 100)
	if err != nil {
		return nil, err
	}
	return RecordValues(evidence, rrType), nil
}

// RecordValues returns the data of the DNS records of one type among an
// asset's stored evidence, such as a DS record's
// `<key tag> <algorithm> <digest type> <digest>`.
func RecordValues(evidence []Evidence, rrType int) []string {
	var out []string
	for _, e := range evidence {
		data, err := json.Marshal(e.Property)
		if err != nil {
			continue
		}

		var p struct {
			Name   string `json:"property_name"`
			Header struct {
				RRType int `json:"rr_type"`
			} `json:"header"`
			Data string `json:"data"`
		}
		if json.Unmarshal(data, &p) == nil && p.Name == DNSRecordProperty && p.Header.RRType == rrType &&
			p.Data != "" {
			out = append(out, p.Data)
		}
	}

	return out
}
